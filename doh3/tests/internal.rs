mod support {
    mod authority;

    pub use authority::{endpoint, leaf_with_ski, owner};
}

// Compile the private handlers with their tests, keeping them out of the public API.
pub mod unit {
    mod ext {
        include!("../src/ext.rs");
    }
    mod lookup;
    mod publish;
    mod service;

    use service::read_body_limited;
    pub use service::{BuildError, Doh3};
}
