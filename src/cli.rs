use clap::{Parser, Subcommand};
use crate::utils::PasswordConfig;

#[derive(Parser)]
#[command(name = "passgen")]
#[command(about = "Advanced Password Generator")]
#[command(version = "1.0")]
#[command(long_about = "Generate secure passwords with various algorithms and customization options")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
    
    #[arg(short, long, help = "Show password strength analysis")]
    pub show_strength: bool,
    
    #[arg(short, long, help = "Save passwords to file")]
    pub save: Option<String>,
    
    #[arg(long, help = "Output format for saved passwords", default_value = "text")]
    pub format: crate::utils::SaveFormat,
}

#[derive(Subcommand)]
pub enum Command {
    /// Generate passwords with custom options
    Generate(PasswordConfig),
    
    /// Analyze password strength
    Analyze {
        #[arg(help = "Password to analyze")]
        password: String,
    },
    
    /// Show password strength rules
    StrengthRules,
}