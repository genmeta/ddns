mod support {
    mod authority;

    pub use authority::{endpoint, leaf_with_ski, owner};
}

// Compile the private implementation with its tests without exposing test hooks.
#[path = "../src/lib.rs"]
pub mod implementation;

use implementation::*;

mod unit {
    mod cache;
    mod lookup;
    mod protocol;
    mod publish;
    mod records;
    mod service;

    use service::H3NameService;
}
