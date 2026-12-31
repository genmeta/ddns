mod api;
mod records;

use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use dhttp::{CertificateDer, Router};
use records::RecordSet;
use tokio::time::sleep;

use crate::{LOOKUP, PUBLISH, TTL};

/// An in-memory authority for signed E records. Each mounted server owns its leases.
pub struct NameServer {
    /// Trust anchors for publications, independent of the H3 transport roots.
    pub root_certs: Vec<CertificateDer<'static>>,
    pub(crate) names: Mutex<HashMap<String, RecordSet>>,
}

impl Default for NameServer {
    fn default() -> Self {
        Self {
            root_certs: vec![CertificateDer::from(dhttp::DHTTP_ROOT_CA_DER)],
            names: Mutex::default(),
        }
    }
}

impl NameServer {
    /// Install both handlers on the application's router on a running Tokio runtime.
    /// The application owns the endpoint, listener and socket bindings.
    pub fn mount(self, router: &mut Router) -> dhttp::Result<()> {
        let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let server = Arc::new(self);
        let publisher = server.clone();
        let weak = Arc::downgrade(&server);
        router.post(PUBLISH, move |req, res| publisher.clone().publish(req, res))?;
        router.get(LOOKUP, move |req, res| server.clone().lookup(req, res))?;
        runtime.spawn(async move {
            loop {
                sleep(Duration::from_secs(TTL.into())).await;
                let Some(server) = weak.upgrade() else { break };
                server.cleanup();
            }
        });
        Ok(())
    }
}
