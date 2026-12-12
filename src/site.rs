use crate::model::*;
pub static SITE: Site = Site {
    access_log: true,
    listeners: &[],
    hosts: &[],
    pools: &[],
    providers: &[],
    policies: &[],
    networks: &[],
};
