"""Exercise real multiplexed HTTP/3 streams against the login VM's Gate."""
import asyncio
import hashlib
import json
import socket
from contextlib import suppress
from dataclasses import dataclass, field

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.buffer import Buffer
from aioquic.h3.connection import H3_ALPN, FrameType, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, StreamDataReceived, StreamReset


@dataclass
class Response:
    stream: int
    headers: list = field(default_factory=list)
    body: bytearray = field(default_factory=bytearray)
    ended: asyncio.Event = field(default_factory=asyncio.Event)
    started: asyncio.Event = field(default_factory=asyncio.Event)
    reset: int | None = None

    async def wait(self, status=200):
        await asyncio.wait_for(self.ended.wait(), 10)
        assert self.reset is None, self.reset
        assert self.headers and int(self.headers[0][b":status"]) == status, self.headers
        return bytes(self.body)


class ObservedH3(H3Connection):
    # aioquic does not expose GOAWAY as an application event.
    def __init__(self, quic):
        super().__init__(quic)
        self.goaway = asyncio.get_running_loop().create_future()

    def _handle_control_frame(self, frame_type, frame_data):
        if frame_type == FrameType.GOAWAY and not self.goaway.done():
            self.goaway.set_result(Buffer(data=frame_data).pull_uint_var())
        super()._handle_control_frame(frame_type, frame_data)


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = ObservedH3(self._quic)
        self.requests = {}

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            for response in self.requests.values():
                response.reset = -1
                response.ended.set()
        if isinstance(event, StreamReset):
            if response := self.requests.pop(event.stream_id, None):
                response.reset = event.error_code
                response.ended.set()
        for frame in self.http.handle_event(event):
            if not isinstance(frame, (HeadersReceived, DataReceived)):
                continue
            response = self.requests.get(frame.stream_id)
            if response is None:
                continue
            if isinstance(frame, HeadersReceived):
                response.headers.append(dict(frame.headers))
            else:
                response.body.extend(frame.data)
                if frame.data:
                    response.started.set()
            if frame.stream_ended:
                self.requests.pop(frame.stream_id)
                response.ended.set()
        # A trailing unknown frame (e.g. h3's GREASE) can carry FIN
        # without producing a matching aioquic HTTP event.
        if isinstance(event, StreamDataReceived) and event.end_stream:
            if response := self.requests.pop(event.stream_id, None):
                response.ended.set()

    def request(self, path, *, authority="app.test:9443", data=None, headers=(), trailers=()):
        stream = self._quic.get_next_available_stream_id()
        self.requests[stream] = response = Response(stream)
        self.http.send_headers(stream, [
            (b":method", b"GET" if data is None else b"POST"),
            (b":scheme", b"https"),
            (b":authority", authority.encode()),
            (b":path", path.encode()),
            *headers,
        ], end_stream=data is None and not trailers)
        if data is not None:
            self.http.send_data(stream, data, end_stream=not trailers)
        if trailers:
            self.http.send_headers(stream, list(trailers), end_stream=True)
        self.transmit()
        return response

    def cancel(self, response):
        # The request has already sent FIN. Only the response direction is open.
        self._quic.stop_stream(response.stream, 0x10C)  # H3_REQUEST_CANCELLED
        self.transmit()


def client(port=9443, ca="/run/fixture/ca.pem"):
    config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                               server_name="app.test", cafile=ca)
    return connect("127.0.0.1", port, configuration=config, create_protocol=Client)


class Backend:
    """Observe the actual upstream socket lifetime, even when no bytes are sent."""
    def __init__(self):
        self.active = set()
        self.release = asyncio.Event()

    async def wait_for(self, count):
        async with asyncio.timeout(3):
            while len(self.active) != count:
                await asyncio.sleep(0.01)

    async def handle(self, reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            path = head.split(b" ")[1].split(b"?")[0]
            if b"transfer-encoding: chunked" in head.lower():
                while True:
                    n = int(await reader.readline(), 16)
                    await reader.readexactly(n + 2)
                    if not n:
                        break
            self.active.add(writer)
            if path in (b"/probe/headers", b"/probe/body"):
                if path.endswith(b"body"):
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\nfirst")
                    await writer.drain()
                await reader.read()
                return
            if path == b"/probe/sibling":
                await self.release.wait()
            if path in (b"/probe/truncated", b"/probe/partial-chunk"):
                if path.endswith(b"chunk"):
                    writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")
                else:
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\nfirst")
                await writer.drain()
                await asyncio.sleep(0.1)
                return
            if path == b"/probe/trailers":
                writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                             b"Trailer: X-Final\r\n\r\n2\r\nok\r\n0\r\nX-Final: yes\r\n\r\n")
                return
            if path == b"/probe/slow":
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 67108864\r\n\r\n")
                for _ in range(1024):
                    writer.write(b"s" * 65536)
                    await writer.drain()
                return
            body = b"ok"
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n" + body)
            await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            self.active.discard(writer)
            writer.close()
            with suppress(ConnectionError):
                await writer.wait_closed()


async def cancellation(c, backend):
    for stage in ("headers", "body"):
        backend.release.clear()
        stalled = c.request("/probe/" + stage)
        sibling = c.request("/probe/sibling")
        await backend.wait_for(2)
        if stage == "body":
            await asyncio.wait_for(stalled.started.wait(), 3)
        c.cancel(stalled)
        await backend.wait_for(1)
        assert not sibling.ended.is_set()
        backend.release.set()
        assert await sibling.wait() == b"ok"
        await backend.wait_for(0)
    for path in ("/probe/truncated", "/probe/partial-chunk"):
        broken = c.request(path)
        await asyncio.wait_for(broken.ended.wait(), 3)
        assert broken.reset is not None and broken.reset >= 0, broken
    assert await c.request("/probe/ok").wait() == b"ok"


async def retirement(backend):
    async with client() as c:
        backend.release.clear()
        sibling = c.request("/probe/sibling")
        await backend.wait_for(1)
        # Normal reuse does not consume the reset budget. Exercise both
        # cancellation before dispatch and locally reset partial responses.
        for i in range(64):
            assert await c.request("/probe/ok").wait() == b"ok"
            if i % 2:
                broken = c.request("/probe/truncated")
            else:
                broken = c.request("/probe/headers")
                c.cancel(broken)
            await asyncio.wait_for(broken.ended.wait(), 3)
            assert broken.reset is not None and broken.reset >= 0
        first_rejected = await asyncio.wait_for(c.http.goaway, 3)
        assert first_rejected == broken.stream + 4, first_rejected
        assert not sibling.ended.is_set()
        backend.release.set()
        assert await sibling.wait() == b"ok"
        await asyncio.wait_for(c.wait_closed(), 5)
    await backend.wait_for(0)


async def quiet_request(backend):
    # Both peers are silent beyond the transport's 30 second default. Only
    # the connection with no in-flight request should be retired.
    async with client() as idle, client() as active:
        assert await idle.request("/probe/ok").wait() == b"ok"
        backend.release.clear()
        quiet = active.request("/probe/sibling")
        await backend.wait_for(1)
        start = asyncio.get_running_loop().time()
        await asyncio.wait_for(idle.wait_closed(), 40)
        assert asyncio.get_running_loop().time() - start >= 28
        await asyncio.sleep(2)
        assert not quiet.ended.is_set()
        backend.release.set()
        assert await quiet.wait() == b"ok"
        assert await active.request("/probe/ok").wait() == b"ok"
    await backend.wait_for(0)


async def parity(c):
    await c.request("/api").wait(401)
    await c.request("/inspect", authority="legacy.test:9443").wait(421)
    await c.request("/inspect", authority="app.test:1234").wait(421)
    fake = [(b"x-gate-peer", b"192.0.2.1")]
    await c.request("/offsite", headers=fake).wait(403)
    data = json.loads(await c.request("/inspect", headers=fake).wait())
    assert data["peer"] == "127.0.0.1", data
    for length in (4096, 4097):
        payload = b"x" * length
        for headers in ([], [(b"content-length", str(length).encode())]):
            reply = c.request("/echo", data=payload, headers=headers)
            body = await reply.wait(200 if length == 4096 else 413)
            if length == 4096:
                assert body == hashlib.sha256(payload).hexdigest().encode()
    # Request trailers never enter the upstream header map. Pingora 0.9.1's
    # H1 upstream consumes chunked trailers without exposing them to Gate.
    reply = c.request("/echo", data=b"hello", trailers=[(b"x-final", b"yes")])
    assert await reply.wait() == hashlib.sha256(b"hello").hexdigest().encode()
    reply = c.request("/probe/trailers")
    assert await reply.wait() == b"ok" and len(reply.headers) == 1
    events = c.request("/events")
    await asyncio.wait_for(events.started.wait(), 2)
    assert not events.ended.is_set()
    await c.request("/inspect").wait()
    assert await events.wait() == b"data: first\n\ndata: last\n\n"


async def main():
    backend = Backend()
    async with await asyncio.start_server(backend.handle, "127.0.0.1", 8101):
        await retirement(backend)
        await quiet_request(backend)
        async with client() as c:
            await cancellation(c, backend)
            await parity(c)
            async with client() as slow:
                slow._transport.pause_reading()
                try:
                    slow.request("/probe/slow")
                    await backend.wait_for(1)
                    assert await c.request("/probe/ok").wait() == b"ok"
                finally:
                    slow._transport.resume_reading()
            await backend.wait_for(0)
            c.request("/probe/headers")
            await backend.wait_for(1)
        # Losing the whole connection must also cancel the upstream read.
        await backend.wait_for(0)
        async with client() as c:
            c.request("/probe/headers")
            await backend.wait_for(1)
            proc = await asyncio.create_subprocess_exec("systemctl", "stop", "gate")
            assert await asyncio.wait_for(proc.wait(), 20) == 0
            await backend.wait_for(0)

        # TCP alone must never satisfy readiness when the UDP port is busy.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as blocker:
            blocker.bind(("127.0.0.1", 9443))
            proc = await asyncio.create_subprocess_exec("systemctl", "start", "gate")
            assert await asyncio.wait_for(proc.wait(), 10) != 0


if __name__ == "__main__":
    asyncio.run(main())
