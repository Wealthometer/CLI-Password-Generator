mod cli;
mod generator;
mod security;
mod utils;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Command};
use generator::PasswordGenerator;
use security::PasswordStrength;
use utils::{PasswordConfig, SaveFormat};

fn main() -> Result<()> {
    let cli = Cli::parse();
    
    match &cli.command {
        Command::Generate(config) => {
            let generator = PasswordGenerator::new(config.clone());
            let passwords = generator.generate_passwords()?;
            
            for (i, password) in passwords.iter().enumerate() {
                println!("Password {}: {}", i + 1, password);
                
                if cli.show_strength {
                    let strength = PasswordStrength::analyze(password);
                    println!("Strength: {}\n", strength);
                }
            }
            
            if let Some(path) = &cli.save {
                utils::save_passwords(&passwords, path, cli.format)?;
                println!("Passwords saved to: {}", path);
            }
        }
        Command::Analyze { password } => {
            let strength = PasswordStrength::analyze(password);
            println!("Password Analysis:");
            println!("Password: {}", password);
            println!("Strength: {}", strength);
            println!("Entropy: {:.2} bits", strength.entropy());
            println!("Estimated cracking time: {}", strength.estimated_crack_time());
        }
        Command::StrengthRules => {
            println!("Password Strength Rules:");
            println!("1. At least 12 characters");
            println!("2. Mix of uppercase and lowercase letters");
            println!("3. Include numbers");
            println!("4. Include special characters");
            println!("5. No common words or patterns");
            println!("6. No personal information");
        }
    }
    
    Ok(())
}