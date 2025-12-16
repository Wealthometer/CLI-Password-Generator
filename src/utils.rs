use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use thiserror::Error;
use clap::{Parser, Args};

#[derive(Clone, Debug, Serialize, Deserialize, Args)]
pub struct PasswordConfig {
    #[arg(short = 'l', long, default_value = "16", help = "Password length")]
    pub length: usize,
    
    #[arg(short = 'n', long, default_value = "1", help = "Number of passwords to generate")]
    pub count: usize,
    
    #[arg(long, default_value = "true", help = "Include lowercase letters")]
    pub lowercase: bool,
    
    #[arg(long, default_value = "true", help = "Include uppercase letters")]
    pub uppercase: bool,
    
    #[arg(long, default_value = "true", help = "Include digits")]
    pub digits: bool,
    
    #[arg(long, default_value = "true", help = "Include special characters")]
    pub special: bool,
    
    #[arg(long, default_value = "false", help = "Generate memorable passphrase")]
    pub memorable: bool,
    
    #[arg(long, default_value = "false", help = "Use cryptographically secure algorithm")]
    pub secure: bool,
    
    #[arg(long, default_value = "false", help = "Exclude ambiguous characters (Il1O0)")]
    pub no_ambiguous: bool,
    
    #[arg(long, default_value = "false", help = "Exclude similar characters (iIl1|)")]
    pub no_similar: bool,
    
    #[arg(long, help = "Custom character set")]
    pub charset: Option<String>,
    
    #[arg(long, help = "Pattern for password (e.g., LLLLddddSSSS)")]
    pub pattern: Option<String>,
}

#[derive(clap::ValueEnum, Clone, Debug)]
pub enum SaveFormat {
    Text,
    Json,
    Csv,
}

#[derive(Error, Debug)]
pub enum PasswordError {
    #[error("Invalid password length: {0}")]
    InvalidLength(usize),
    #[error("No character sets selected")]
    NoCharacterSets,
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),
}

pub fn save_passwords(
    passwords: &[String],
    path: &str,
    format: SaveFormat,
) -> Result<(), PasswordError> {
    let content = match format {
        SaveFormat::Text => {
            passwords.join("\n")
        }
        SaveFormat::Json => {
            serde_json::to_string_pretty(passwords)?
        }
        SaveFormat::Csv => {
            let mut csv = String::new();
            for (i, password) in passwords.iter().enumerate() {
                csv.push_str(&format!("{},{}\n", i + 1, password));
            }
            csv
        }
    };
    
    fs::write(path, content)?;
    Ok(())
}