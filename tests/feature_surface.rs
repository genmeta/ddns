#[test]
fn protocol_and_candidates_are_always_public() {
    use ddns::{
        candidates::EndpointLookup,
        wire::{ERecord, Packet},
    };

    let _ = EndpointLookup::all();
    let legacy: ddns::core::parser::record::endpoint::EndpointAddr =
        ERecord::direct("127.0.0.1:443".parse().unwrap());
    let record: ddns::core::MdnsEndpoint = legacy;
    let packet: ddns::core::MdnsPacket =
        Packet::answer_e_records(0, [("demo.dhttp.net", &[record][..])]);
    let parsed: ddns::core::parser::packet::Packet = packet;
    let reexported: ddns::wire::parser::packet::Packet = parsed;
    assert!(reexported.is_response());
}

#[tokio::test]
async fn resolver_and_publisher_are_exported_at_crate_root() {
    use ddns::{PublishError, Publisher, Resolver, ResolverError};
    use dhttp::{Endpoint, Scope, Scopes};
    use futures::StreamExt;
    use qdns::{EndpointAddr, NameService, Resolve, Source};

    let resolve: fn(Scopes) -> Result<Resolver, ResolverError> = Resolver::new;
    let _: fn(&Endpoint, Scopes) -> Result<Publisher, PublishError> = Publisher::new;
    let resolver = resolve(Scope::Loopback.into()).unwrap();
    let registered = NameService::get();
    for service in [&resolver as &dyn Resolve, registered.as_ref()] {
        let mut records = service.lookup("127.0.0.1", "443", None).await.unwrap();
        assert_eq!(
            records.next().await,
            Some((
                Source::System,
                EndpointAddr::direct("127.0.0.1:443".parse().unwrap())
            ))
        );
    }
    resolver.refresh().await;
    resolver.shutdown().await.unwrap();

    {
        resolve(Scope::External.into()).unwrap();
        let registered = NameService::get().to_string();
        resolve(Scope::External.into()).unwrap();
        assert_eq!(NameService::get().to_string(), registered);
    }

    {
        dhttp::init().await.unwrap();
        let internal = resolve(Scope::Internal.into()).unwrap();
        let registered = NameService::get().to_string();
        assert!(matches!(
            resolve(Scope::Internal.into()),
            Err(ResolverError::MdnsAlreadyStarted)
        ));
        internal.shutdown().await.unwrap();
        let replacement = resolve(Scope::Internal.into()).unwrap();
        assert_eq!(NameService::get().to_string(), registered);
        internal.shutdown().await.unwrap();
        assert!(matches!(
            resolve(Scope::Internal.into()),
            Err(ResolverError::MdnsAlreadyStarted)
        ));
        replacement.shutdown().await.unwrap();
        dhttp::shutdown().await.unwrap();
    }
}

#[test]
fn h3_surface_accepts_qdns_services_and_publishers() {
    fn service<T: qdns::Service>() {}
    fn publisher<T: qdns::Publish>() {}
    service::<ddns::H3Resolver>();
    publisher::<ddns::DdnsPublisher>();
    let _: Option<ddns::h3::H3Resolver> = None::<ddns::H3Resolver>;
    let _: Option<ddns::h3::DdnsPublisher> = None::<ddns::DdnsPublisher>;
}

#[test]
fn mdns_surface_accepts_qdns_services() {
    fn service<T: qdns::Service>() {}
    service::<ddns::Mdns>();
    let _: Option<ddns::mdns::Mdns> = None::<ddns::Mdns>;
    let _: Option<ddns::mdns::MdnsBinding> = None::<ddns::MdnsBinding>;
}
