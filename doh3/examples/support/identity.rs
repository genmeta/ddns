use std::{env, fs, io, path::PathBuf, sync::Arc};

use ddns::Endpoint;
use qtls::{CertificateDer, PemObject, PrivateKeyDer};
use rustls_pki_types::DnsName;

pub fn load_identity(name: &str) -> Result<Arc<Endpoint>, Box<dyn std::error::Error>> {
    let input = name.trim().to_ascii_lowercase();
    let profile = input
        .strip_suffix(".dhttp.net")
        .or_else(|| input.strip_suffix('~'))
        .unwrap_or(&input);
    let name = format!("{profile}.dhttp.net");
    if name.contains('_') || DnsName::try_from(name.as_str()).is_err() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid DHTTP identity").into());
    }
    let home = env::var_os("DHTTP_HOME")
        .map(PathBuf::from)
        .or_else(|| env::home_dir().map(|home| home.join(".dhttp")))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "cannot locate DHTTP home"))?;
    let ssl = home.join(profile).join("ssl");
    let pem = fs::read(ssl.join("fullchain.crt"))?;
    let chain = CertificateDer::pem_slice_iter(&pem).collect::<Result<Vec<_>, _>>()?;
    if chain.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty certificate chain").into());
    }
    let key = fs::File::open(ssl.join("privkey.pem"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        if key.metadata()?.permissions().mode() & 0o777 != 0o400 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "privkey.pem must have mode 0400",
            )
            .into());
        }
    }
    let key = PrivateKeyDer::from_pem_reader(key)?;
    let ocsp = fs::read(ssl.join("stapling.ocsp"))?;
    Ok(Endpoint::new(&name, chain, key, ocsp)?)
}
