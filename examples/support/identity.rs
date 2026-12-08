use std::{env, fs, io, path::PathBuf};

use dhttp::Endpoint;
use dhttp_identity::name::DhttpName;
use qtls::{CertificateDer, PemObject, PrivateKeyDer};

pub fn load_identity(name: &str) -> Result<Endpoint, Box<dyn std::error::Error>> {
    let name = dhttp::normalize_name(name)
        .filter(|name| !name.contains('*'))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid DHTTP identity"))?;
    let home = env::var_os("DHTTP_HOME")
        .map(PathBuf::from)
        .or_else(|| env::home_dir().map(|home| home.join(".dhttp")))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "cannot locate DHTTP home"))?;
    let ssl = home
        .join(
            name.strip_suffix(DhttpName::SUFFIX)
                .expect("normalized name"),
        )
        .join("ssl");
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
    Ok(Endpoint::from(qbase::endpoint::Endpoint::new(
        &name, chain, key, ocsp,
    )?))
}
