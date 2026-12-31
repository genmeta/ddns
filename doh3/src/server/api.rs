use std::{
    io,
    sync::Arc,
    time::{Duration, SystemTime},
};

use ddns::{DhttpNameExt, VarInt, io::Packet};
use dhttp::{
    H3Error, HeaderName, HeaderValue, Read, RemoteAuthority, Request, Response, StatusCode, Uri,
    Write,
};
use dquic::RootCerts;
use http::header::{CACHE_CONTROL, DATE, EXPIRES, LAST_MODIFIED};
use httpdate::fmt_http_date;
use tokio::{io::AsyncWriteExt, time::Instant};
use url::form_urlencoded;

use super::NameServer;
use crate::{
    CONTENT_TYPE, DNS_PACKET_LIMIT, LEASE, LOOKUP, MAX_LOOKUP_RESPONSE_BYTES, PUBLISH,
    read_body_limited,
};

impl NameServer {
    pub(super) async fn publish(
        self: Arc<Self>,
        req: Request<Read>,
        res: Response<Write>,
    ) -> Result<(), H3Error> {
        let (name, _) = match parameters(&req.uri()?, PUBLISH) {
            Ok(query) => query,
            Err(status) => return finish(res, status).await,
        };
        let Some(peer) = req.extension::<RemoteAuthority>()? else {
            return finish(res, StatusCode::FORBIDDEN).await;
        };
        if !peer.name().equal(&name) {
            return finish(res, StatusCode::FORBIDDEN).await;
        }
        if req
            .headers()?
            .get(http::header::CONTENT_TYPE)
            .is_none_or(|value| value != CONTENT_TYPE)
        {
            return finish(res, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
        }
        let body = match read_body_limited(req, DNS_PACKET_LIMIT).await {
            Ok(body) => body,
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                return finish(res, StatusCode::PAYLOAD_TOO_LARGE).await;
            }
            Err(err) => return Err(err.into()),
        };
        let Ok(roots) = RootCerts::certificates() else {
            return finish(res, StatusCode::INTERNAL_SERVER_ERROR).await;
        };
        match self.accept(name, &peer.certificates()[0], &body, &roots) {
            Ok(lease) => {
                res.set_header(
                    HeaderName::from_static(LEASE),
                    HeaderValue::from(lease.as_millis() as u64),
                );
                finish(res, StatusCode::OK).await
            }
            Err(status) => finish(res, status).await,
        }
    }

    pub(super) async fn lookup(
        self: Arc<Self>,
        req: Request<Read>,
        mut res: Response<Write>,
    ) -> Result<(), H3Error> {
        let (name, sequence) = match parameters(&req.uri()?, LOOKUP) {
            Ok(query) => query,
            Err(status) => return finish(res, status).await,
        };
        loop {
            let Some(answer) = self.answer(&name, sequence) else {
                return finish(res, StatusCode::NOT_FOUND).await;
            };
            // The publisher signed the TTL. Only HTTP headers can age the answer.
            let body = Packet::answer_records(0, answer.records).to_bytes()?;
            if body.len() > MAX_LOOKUP_RESPONSE_BYTES {
                return finish(res, StatusCode::INTERNAL_SERVER_ERROR).await;
            }
            let date = SystemTime::now();
            let now = Instant::now();
            if answer.expires_at <= now {
                continue;
            }
            let seconds = (answer.expires_at - now).as_secs();
            let control = format!("private, max-age={seconds}, must-revalidate");
            res.set_header(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static(CONTENT_TYPE),
            )
            .set_header(DATE, fmt_http_date(date).parse().unwrap())
            .set_header(
                LAST_MODIFIED,
                fmt_http_date(answer.modified_at.min(date)).parse().unwrap(),
            )
            .set_header(CACHE_CONTROL, control.parse().unwrap())
            .set_header(
                EXPIRES,
                fmt_http_date(date + Duration::from_secs(seconds))
                    .parse()
                    .unwrap(),
            );
            res.write_all(&body).await?;
            res.shutdown().await?;
            return Ok(());
        }
    }
}

fn parameters(uri: &Uri, path: &str) -> Result<(String, Option<VarInt>), StatusCode> {
    // Router matches path prefixes. These two resources only accept exact paths.
    if uri.path() != path {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut host = None;
    let mut sequence = None;
    for (key, value) in form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "host" if host.is_none() && value.as_ref().is_dhttp_name() => {
                host = Some(value.to_ascii_lowercase());
            }
            "sequence"
                if path == LOOKUP
                    && sequence.is_none()
                    && value.bytes().all(|b| b.is_ascii_digit()) =>
            {
                let n = value.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
                sequence = Some(VarInt::from_u64(n).map_err(|_| StatusCode::BAD_REQUEST)?);
            }
            _ => return Err(StatusCode::BAD_REQUEST),
        }
    }
    Ok((host.ok_or(StatusCode::BAD_REQUEST)?, sequence))
}

async fn finish(mut res: Response<Write>, status: StatusCode) -> Result<(), H3Error> {
    res.set_status(status)
        .set_header(DATE, fmt_http_date(SystemTime::now()).parse().unwrap())
        .set_header(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res.shutdown().await?;
    Ok(())
}
