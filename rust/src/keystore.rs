//! Node key storage.
//!
//! Rust counterpart of the C keystore package
//! (`src/packages/keystore/`, `keystore.c`): holds the node Ed25519
//! identity keypair (with the X25519 encryption keypair converted
//! from it), generates keypairs, and saves/loads the private key
//! to/from a passphrase-encrypted file. Not yet implemented.
