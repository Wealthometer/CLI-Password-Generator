use colored::*;
use std::collections::HashSet;

pub struct PasswordStrength {
    pub score: u8,
    pub feedback: Vec<String>,
}

impl PasswordStrength {
    pub fn analyze(password: &str) -> Self {
        let mut score: u8 = 0;
        let mut feedback = Vec::new();

        // --- 1. Length check (Max 2 points) ---
        match password.len() {
            0..=7 => {
                feedback.push("Password is too short (use at least 8 characters)".to_string());
            }
            8..=11 => {
                score += 1;
                feedback.push("Consider using at least 12 characters".to_string());
            }
            _ => {
                score += 2;
            }
        }

        // --- 2. Character variety checks (Max 4 points) ---
        let has_lowercase = password.chars().any(|c| c.is_lowercase());
        let has_uppercase = password.chars().any(|c| c.is_uppercase());
        let has_digit = password.chars().any(|c| c.is_digit(10));
        
        // Use standard Rust character classification for special characters
        // security.rs (Line 34)
        // Use is_ascii_punctuation() which is a valid char method.
        let has_special = password.chars().any(|c| c.is_ascii_punctuation());

        if has_lowercase { score += 1; } else { feedback.push("Add lowercase letters".to_string()); }
        if has_uppercase { score += 1; } else { feedback.push("Add uppercase letters".to_string()); }
        if has_digit { score += 1; } else { feedback.push("Add numbers".to_string()); }
        if has_special { score += 1; } else { feedback.push("Add special characters".to_string()); }

        // --- 3. Deductions/Bonuses ---

        // Common patterns check (Deduction 2 points)
        if Self::is_common_password(password) {
            // FIX: Add u8 suffix to resolve ambiguous numeric type
            score = score.saturating_sub(2u8);
            feedback.push("This is a common password".to_string());
        }

        // Sequential characters check (Deduction 1 point)
        if Self::has_sequential_chars(password, 3) {
            // FIX: Add u8 suffix
            score = score.saturating_sub(1u8);
            feedback.push("Avoid sequential characters (abc, 123, etc.)".to_string());
        }

        // Repeated characters check (Deduction 1 point)
        if Self::has_repeated_chars(password, 3) {
            // FIX: Add u8 suffix
            score = score.saturating_sub(1u8);
            feedback.push("Avoid repeated characters".to_string());
        }

        // Entropy bonus (1 point)
        let unique_chars: HashSet<char> = password.chars().collect();
        // Check for high character diversity relative to length
        if password.len() > 5 && unique_chars.len() as f32 / password.len() as f32 >= 0.7 {
            score = score.saturating_add(1); // Use saturating_add for safety
        }

        Self { score, feedback }
    }

    /// Checks against a list of common, easily guessable passwords.
    fn is_common_password(password: &str) -> bool {
        // Lowercase the input password for case-insensitive checking
        let lower_password = password.to_lowercase();
        let common_passwords = [
            "password", "123456", "qwerty", "letmein", "welcome",
            "admin", "password123", "monkey", "dragon", "baseball",
        ];

        common_passwords.contains(&lower_password.as_str())
    }

    /// Checks for sequential characters (e.g., 'abc', '123') of a given length.
    fn has_sequential_chars(password: &str, length: usize) -> bool {
        let chars: Vec<char> = password.chars().collect();

        if chars.len() < length { return false; }

        for window in chars.windows(length) {
            let mut sequential = true;
            for i in 1..window.len() {
                // Check if ASCII value difference is exactly 1 (sequential)
                let prev = window[i - 1] as u32;
                let curr = window[i] as u32;

                if curr != prev + 1 {
                    sequential = false;
                    break;
                }
            }

            if sequential {
                return true;
            }
        }

        false
    }

    /// Checks for repeated characters (e.g., 'aaa', '$$$') of a given length.
    fn has_repeated_chars(password: &str, length: usize) -> bool {
        let chars: Vec<char> = password.chars().collect();

        if chars.len() < length { return false; }

        for window in chars.windows(length) {
            let first = window[0];
            // Check if all characters in the window are the same as the first one
            if window.iter().all(|&c| c == first) {
                return true;
            }
        }

        false
    }

    /// Returns a simple measure of entropy based on the calculated score.
    pub fn entropy(&self) -> f64 {
        // Using the score to provide a rough entropy estimate (simplified)
        (self.score as f64).powf(1.5) * 5.0
    }

    /// Provides a human-readable estimated crack time based on the score.
    pub fn estimated_crack_time(&self) -> String {
        match self.score {
            0..=3 => "Instantly".to_string(),
            4..=5 => "Seconds to minutes".to_string(),
            6..=7 => "Hours to days".to_string(),
            8..=9 => "Months to years".to_string(),
            _ => "Centuries".to_string(), // Covers 10 and u8::MAX
        }
    }
}

impl std::fmt::Display for PasswordStrength {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (strength, color) = match self.score {
            0..=3 => ("Very Weak", "red"),
            4..=5 => ("Weak", "yellow"),
            6..=7 => ("Good", "blue"),
            8..=9 => ("Strong", "green"),
            _ => ("Very Strong", "bright_green"), // Covers 10 and u8::MAX
        };

        // Output colored strength
        write!(f, "{}", strength.color(color).bold())?;

        // Output suggestions if any exist
        if !self.feedback.is_empty() {
            write!(f, "\n\n{}", "Suggestions:".bold())?;
            for suggestion in &self.feedback {
                write!(f, "\n  • {}", suggestion.color("cyan"))?;
            }
        }

        Ok(())
    }
}