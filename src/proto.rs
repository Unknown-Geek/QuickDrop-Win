#![allow(dead_code)] // Wired into NearbyConnection in Step 3+.

//! Generated Google Quick Share / UKEY2 protocol definitions.
//!
//! The `.proto` files are copied verbatim from `leonboe1/QuickDrop` and are
//! compiled by `build.rs` with a vendored `protoc`. Keeping the generated
//! types in one module mirrors the Swift protobuf package layout and lets the
//! wire format stay byte-for-byte compatible with the macOS and Android apps.

#![allow(clippy::all)]

pub mod securemessage {
    include!(concat!(env!("OUT_DIR"), "/securemessage.rs"));
}

pub mod securegcm {
    include!(concat!(env!("OUT_DIR"), "/securegcm.rs"));
}

pub mod location {
    pub mod nearby {
        pub mod connections {
            include!(concat!(env!("OUT_DIR"), "/location.nearby.connections.rs"));
        }
        pub mod proto {
            pub mod sharing {
                include!(concat!(
                    env!("OUT_DIR"),
                    "/location.nearby.proto.sharing.rs"
                ));
            }
        }
    }
}

pub mod sharing {
    pub mod nearby {
        include!(concat!(env!("OUT_DIR"), "/sharing.nearby.rs"));
    }
}

pub use location::nearby::connections as nearby_connections;
#[allow(unused_imports)]
pub use location::nearby::proto::sharing as nearby_sharing_enums;
pub use securegcm as ukey;
pub use securemessage as secure_message;
pub use sharing::nearby as nearby_sharing;
