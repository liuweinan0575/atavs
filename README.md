# Paper Implementation: **Anonymous Transaction Amount Verification System based on Zero Knowledge Range Proof**

This repository provides a Rust implementation of the cryptographic protocol described in the paper **"Anonymous Transaction Amount Verification System based on Zero Knowledge Range Proof"**, including:
- Group signature setup, issuance, signing, and verification
- Range proof generation and verification
- Integration with Paillier homomorphic encryption


---

## 🛠️ Requirements

- **Rust** (stable toolchain recommended)
  - Install via [rustup](https://rustup.rs/):  
    ```bash
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
    ```

All dependencies are declared in `Cargo.toml` and will be automatically fetched by Cargo.

### Key Dependencies
- `bls12_381` (custom fork with GT support)
- `paillier`
- `group`, `ff`, `serde`, `sha2`, `rand`, `byteorder`
- `slice_as_array` (custom fork)

> ⚠️ This project uses **custom Git branches** for `bls12_381` and `slice_as_array`. Ensure you have internet access during build.

---

## ▶️ Building & Testing

### Build the project
```bash
cargo build
```

### Run all tests (including the main end-to-end test)
The primary test is `test_all`, which validates:
- Group key generation (`setup`)
- Credential issuance (`issue`)
- Signature creation (`sign`)
- Signature verification (`verify`)
- Membership check (`is_signed_member`)

Run it with:
```bash
cargo test --release
```