mod api;
mod records;

use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use dhttp::Router;
use records::RecordSet;
use tokio::time::sleep;

use crate::{LOOKUP, PUBLISH, TTL};

/// An in-memory authority for signed E records. Each mounted server owns its leases.
#[derive(Default)]
pub struct NameServer {
    pub(crate) names: Mutex<HashMap<String, RecordSet>>,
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
