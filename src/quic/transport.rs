//! h3-quinn hides SendStream::stopped(). Keep its control streams, but
//! accept the request streams ourselves so cancellation also wakes a proxy
//! waiting on a silent upstream, even after the client has sent FIN.
use bytes::{Buf, Bytes};
use futures_util::Stream;
use h3::{
    error::Code,
    quic::{
        self, ConnectionErrorIncoming as ConnError, StreamErrorIncoming as StreamError, StreamId,
        WriteBuf,
    },
};
use std::{
    future::Future,
    pin::{pin, Pin},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{ready, Context, Poll},
};

type Stopped =
    Pin<Box<dyn Future<Output = Result<Option<quinn::VarInt>, quinn::StoppedError>> + Send + Sync>>;
type Incoming = Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>;

// h3 accepts one request at a time, before resolving headers. Pair the stop
// observer with that accept, never with the order in which headers arrive.
#[derive(Default)]
pub(super) struct StreamState {
    stopped: Mutex<Option<Stopped>>,
    resets: AtomicUsize,
}

impl StreamState {
    pub fn take(&self) -> Stopped {
        self.stopped
            .lock()
            .unwrap()
            .take()
            .expect("accepted QUIC stream")
    }

    pub fn resets(&self) -> usize {
        self.resets.load(Ordering::Relaxed)
    }
}

pub(super) struct Transport {
    connection: quinn::Connection,
    control: h3_quinn::Connection,
    requests: Pin<Box<dyn Stream<Item = Incoming> + Send + Sync>>,
    state: Arc<StreamState>,
}

impl Transport {
    pub fn new(connection: quinn::Connection, state: Arc<StreamState>) -> Self {
        let conn = connection.clone();
        let requests = async_stream::stream! {
            loop { yield conn.accept_bi().await; }
        };
        Self {
            control: h3_quinn::Connection::new(connection.clone()),
            connection,
            requests: Box::pin(requests),
            state,
        }
    }
}

impl quic::Connection<Bytes> for Transport {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = Self;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnError>> {
        quic::Connection::<Bytes>::poll_accept_recv(&mut self.control, cx)
    }

    fn poll_accept_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bidi, ConnError>> {
        let (send, recv) = ready!(self.requests.as_mut().poll_next(cx))
            .expect("continuous accept loop")
            .map_err(|e| match e {
                quinn::ConnectionError::ApplicationClosed(close) => ConnError::ApplicationClose {
                    error_code: close.error_code.into_inner(),
                },
                quinn::ConnectionError::TimedOut => ConnError::Timeout,
                other => ConnError::Undefined(Arc::new(other)),
            })?;
        *self.state.stopped.lock().unwrap() = Some(Box::pin(send.stopped()));
        Poll::Ready(Ok(Bidi {
            send,
            recv,
            pending: None,
            finished: false,
            state: self.state.clone(),
        }))
    }

    fn opener(&self) -> Self {
        Self::new(self.connection.clone(), self.state.clone())
    }
}

impl quic::OpenStreams<Bytes> for Transport {
    type BidiStream = Bidi;
    type SendStream = h3_quinn::SendStream<Bytes>;

    fn poll_open_bidi(&mut self, _: &mut Context<'_>) -> Poll<Result<Bidi, StreamError>> {
        Poll::Ready(Err(StreamError::Unknown(
            "HTTP/3 servers cannot open request streams".into(),
        )))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamError>> {
        quic::OpenStreams::<Bytes>::poll_open_send(&mut self.control, cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        quic::OpenStreams::<Bytes>::close(&mut self.control, code, reason)
    }
}

pub(super) struct Bidi {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    pending: Option<WriteBuf<Bytes>>,
    finished: bool,
    state: Arc<StreamState>,
}

impl Drop for Bidi {
    fn drop(&mut self) {
        // Quinn otherwise sends a clean FIN on drop, even after a failed
        // upstream read or a cancelled response with a partial body.
        if !self.finished {
            quic::SendStream::reset(self, Code::H3_INTERNAL_ERROR.value());
        }
    }
}

impl quic::RecvStream for Bidi {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamError>> {
        let next = pin!(self.recv.read_chunk(usize::MAX, true));
        Poll::Ready(
            ready!(next.poll(cx))
                .map(|chunk| chunk.map(|c| c.bytes))
                .map_err(|e| match e {
                    quinn::ReadError::Reset(code) => StreamError::StreamTerminated {
                        error_code: code.into_inner(),
                    },
                    other => StreamError::Unknown(Box::new(other)),
                }),
        )
    }

    fn stop_sending(&mut self, code: u64) {
        let _ = self.recv.stop(code.try_into().expect("QUIC error code"));
    }

    fn recv_id(&self) -> StreamId {
        u64::from(self.recv.id())
            .try_into()
            .expect("QUIC stream ID")
    }
}

impl quic::SendStream<Bytes> for Bidi {
    fn send_id(&self) -> StreamId {
        u64::from(self.send.id())
            .try_into()
            .expect("QUIC stream ID")
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamError> {
        if self.pending.is_some() {
            return Err(StreamError::Unknown("pending HTTP/3 frame".into()));
        }
        self.pending = Some(data.into());
        Ok(())
    }

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamError>> {
        if let Some(frame) = &mut self.pending {
            while frame.has_remaining() {
                let n = ready!(Pin::new(&mut self.send).poll_write(cx, frame.chunk())).map_err(
                    |e| match e {
                        quinn::WriteError::Stopped(code) => StreamError::StreamTerminated {
                            error_code: code.into_inner(),
                        },
                        other => StreamError::Unknown(Box::new(other)),
                    },
                )?;
                frame.advance(n);
            }
            self.pending = None;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamError>> {
        ready!(self.poll_ready(cx))?;
        self.send
            .finish()
            .map_err(|e| StreamError::Unknown(Box::new(e)))?;
        self.finished = true;
        Poll::Ready(Ok(()))
    }

    fn reset(&mut self, code: u64) {
        if self.finished {
            return;
        }
        self.state.resets.fetch_add(1, Ordering::Relaxed);
        let _ = self.send.reset(code.try_into().expect("QUIC error code"));
        self.finished = true;
    }
}
