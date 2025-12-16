# Advanced Password Generator CLI

A secure, feature-rich password generator built in Rust.

## Features

- **Multiple Generation Methods**: Random, memorable passphrases, pattern-based
- **Custom Character Sets**: Include/exclude specific character types
- **Security Options**: Cryptographically secure RNG, exclude ambiguous characters
- **Password Analysis**: Strength checking, entropy calculation
- **Export Options**: Save passwords in text, JSON, or CSV format

## Installation

```bash
# Clone and build
git clone <repository>
cd advanced-password-generator
cargo build --release

# Install globally
cargo install --path .