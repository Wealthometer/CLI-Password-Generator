use rand::{Rng, SeedableRng};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand_core::{RngCore, OsRng};
use crate::utils::{PasswordConfig, PasswordError};
use std::collections::HashSet;

const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SPECIAL: &str = "!@#$%^&*()_+-=[]{}|;:,.<>?";
const AMBIGUOUS: &str = "Il1O0";
const SIMILAR: &str = "iIl1|";

const WORDS: &[&str] = &[
    "correct", "horse", "battery", "staple",
    "purple", "monkey", "dishwasher", "trombone",
    "elephant", "giraffe", "penguin", "octopus",
    "keyboard", "window", "garden", "mountain",
    "sunshine", "whisper", "thunder", "silence",
];

pub struct PasswordGenerator {
    config: PasswordConfig,
}

impl PasswordGenerator {
    pub fn new(config: PasswordConfig) -> Self {
        Self { config }
    }
    
    pub fn generate_passwords(&self) -> Result<Vec<String>, PasswordError> {
        let mut passwords = Vec::with_capacity(self.config.count);
        
        for _ in 0..self.config.count {
            let password = if self.config.memorable {
                self.generate_memorable_password()
            } else if let Some(pattern) = &self.config.pattern {
                self.generate_pattern_password(pattern)
            } else {
                self.generate_random_password()?
            };
            passwords.push(password);
        }
        
        Ok(passwords)
    }
    
    fn generate_random_password(&self) -> Result<String, PasswordError> {
        if self.config.length < 4 {
            return Err(PasswordError::InvalidLength(self.config.length));
        }
        
        let charset = self.build_charset()?;
        let mut password_chars: Vec<char> = Vec::with_capacity(self.config.length);
        
        // Ensure at least one character from each selected category
        let mut categories = Vec::new();
        
        if self.config.lowercase {
            categories.push(LOWERCASE.chars().collect::<Vec<_>>());
        }
        if self.config.uppercase {
            categories.push(UPPERCASE.chars().collect::<Vec<_>>());
        }
        if self.config.digits {
            categories.push(DIGITS.chars().collect::<Vec<_>>());
        }
        if self.config.special {
            categories.push(SPECIAL.chars().collect::<Vec<_>>());
        }
        
        // Add one character from each category
        for category in &categories {
            if let Some(&ch) = category.choose(&mut self.get_rng()) {
                password_chars.push(ch);
            }
        }
        
        // Fill remaining length with random characters from full charset
        while password_chars.len() < self.config.length {
            if let Some(&ch) = charset.choose(&mut self.get_rng()) {
                password_chars.push(ch);
            }
        }
        
        // Shuffle the password
        password_chars.shuffle(&mut self.get_rng());
        
        Ok(password_chars.iter().collect())
    }
    
    fn generate_memorable_password(&self) -> String {
        let mut rng = self.get_rng();
        let word_count = (self.config.length as f32 / 6.0).ceil() as usize;
        
        let mut password = String::new();
        for i in 0..word_count {
            if let Some(&word) = WORDS.choose(&mut rng) {
                password.push_str(word);
                
                // Add separator if not last word
                if i < word_count - 1 {
                    let separator = match rng.gen_range(0..4) {
                        0 => "-",
                        1 => "_",
                        2 => ".",
                        _ => "",
                    };
                    password.push_str(separator);
                }
            }
        }
        
        // Add some numbers/special chars if requested
        if self.config.digits || self.config.special {
            let mut modified = password.chars().collect::<Vec<_>>();
            
            if self.config.digits && !modified.is_empty() {
                let idx = rng.gen_range(0..modified.len());
                let digit = char::from_digit(rng.gen_range(0..10), 10).unwrap();
                modified.insert(idx, digit);
            }
            
            if self.config.special && !modified.is_empty() {
                let idx = rng.gen_range(0..modified.len());
                let special = SPECIAL.chars().collect::<Vec<_>>();
                if let Some(&ch) = special.choose(&mut rng) {
                    modified.insert(idx, ch);
                }
            }
            
            password = modified.iter().collect();
        }
        
        password
    }
    
    fn generate_pattern_password(&self, pattern: &str) -> String {
        let mut password = String::new();
        let mut rng = self.get_rng();
        
        for ch in pattern.chars() {
            let next_char = match ch {
                'L' => {
                    let charset = if self.config.no_ambiguous {
                        UPPERCASE.chars()
                            .filter(|c| !AMBIGUOUS.contains(*c))
                            .collect::<Vec<_>>()
                    } else {
                        UPPERCASE.chars().collect()
                    };
                    *charset.choose(&mut rng).unwrap_or(&'A')
                }
                'l' => {
                    let charset = if self.config.no_similar {
                        LOWERCASE.chars()
                            .filter(|c| !SIMILAR.contains(*c))
                            .collect::<Vec<_>>()
                    } else {
                        LOWERCASE.chars().collect()
                    };
                    *charset.choose(&mut rng).unwrap_or(&'a')
                }
                'd' => {
                    let charset = if self.config.no_ambiguous {
                        DIGITS.chars()
                            .filter(|c| !AMBIGUOUS.contains(*c))
                            .collect::<Vec<_>>()
                    } else {
                        DIGITS.chars().collect()
                    };
                    *charset.choose(&mut rng).unwrap_or(&'0')
                }
                'S' => {
                    SPECIAL.chars().collect::<Vec<_>>()
                        .choose(&mut rng)
                        .cloned()
                        .unwrap_or('!')
                }
                _ => ch,
            };
            password.push(next_char);
        }
        
        password
    }
    
    fn build_charset(&self) -> Result<Vec<char>, PasswordError> {
        if let Some(custom) = &self.config.charset {
            return Ok(custom.chars().collect());
        }
        
        let mut charset = String::new();
        
        if self.config.lowercase {
            charset.push_str(LOWERCASE);
        }
        if self.config.uppercase {
            charset.push_str(UPPERCASE);
        }
        if self.config.digits {
            charset.push_str(DIGITS);
        }
        if self.config.special {
            charset.push_str(SPECIAL);
        }
        
        if charset.is_empty() {
            return Err(PasswordError::NoCharacterSets);
        }
        
        // Remove ambiguous characters if requested
        if self.config.no_ambiguous {
            charset = charset.chars()
                .filter(|c| !AMBIGUOUS.contains(*c))
                .collect();
        }
        
        // Remove similar characters if requested
        if self.config.no_similar {
            charset = charset.chars()
                .filter(|c| !SIMILAR.contains(*c))
                .collect();
        }
        
        Ok(charset.chars().collect())
    }
    
    fn get_rng(&self) -> Box<dyn RngCore> {
        if self.config.secure {
            Box::new(OsRng)
        } else {
            Box::new(StdRng::from_entropy())
        }
    }
}