use std::collections::HashSet;
use std::sync::OnceLock;

const COMMON_PASSWORDS: &[&str] = &[
    "123456",
    "123456789",
    "12345",
    "1234567",
    "12345678",
    "1234",
    "111111",
    "123123",
    "000000",
    "654321",
    "qwerty",
    "qwerty123",
    "qwertyuiop",
    "abc123",
    "password",
    "password1",
    "passw0rd",
    "p@ssw0rd",
    "p@ssword",
    "admin",
    "welcome",
    "letmein",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "master",
    "hello",
    "freedom",
    "whatever",
    "trustno1",
    "secret",
    "1q2w3e4r",
];

static NORMALIZED_COMMON_PASSWORDS: OnceLock<HashSet<String>> = OnceLock::new();

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Score {
    VeryWeak,
    Weak,
    Fair,
    Good,
    Strong,
}

impl Score {
    pub fn value(self) -> u8 {
        match self {
            Self::VeryWeak => 0,
            Self::Weak => 1,
            Self::Fair => 2,
            Self::Good => 3,
            Self::Strong => 4,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::VeryWeak => "Very weak",
            Self::Weak => "Weak",
            Self::Fair => "Fair",
            Self::Good => "Good",
            Self::Strong => "Strong",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pattern {
    None,
    Repeated,
    Sequential,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CharacterClasses {
    pub lowercase: bool,
    pub uppercase: bool,
    pub digit: bool,
    pub symbol: bool,
    pub unicode: bool,
}

impl CharacterClasses {
    fn detect(characters: &[char]) -> Self {
        Self {
            lowercase: characters.iter().any(|c| c.is_ascii_lowercase()),
            uppercase: characters.iter().any(|c| c.is_ascii_uppercase()),
            digit: characters.iter().any(|c| c.is_ascii_digit()),
            symbol: characters
                .iter()
                .any(|c| c.is_ascii_punctuation() || c.is_ascii_whitespace()),
            unicode: characters.iter().any(|c| !c.is_ascii()),
        }
    }

    fn pool_size(self) -> u32 {
        let mut size = 0;
        if self.lowercase {
            size += 26;
        }
        if self.uppercase {
            size += 26;
        }
        if self.digit {
            size += 10;
        }
        if self.symbol {
            size += 33;
        }
        if self.unicode {
            size += 100;
        }
        size
    }

    fn count(self) -> usize {
        usize::from(self.lowercase)
            + usize::from(self.uppercase)
            + usize::from(self.digit)
            + usize::from(self.symbol)
            + usize::from(self.unicode)
    }
}

#[derive(Clone, Debug, Default)]
pub struct AuditOptions {
    additional_common_passwords: HashSet<String>,
    pub breached: bool,
}

impl AuditOptions {
    pub fn add_common_password(&mut self, password: &str) {
        self.additional_common_passwords.insert(normalize(password));
    }
}

#[derive(Clone, Debug)]
pub struct AuditReport {
    pub score: Score,
    pub entropy_bits: f64,
    pub length: usize,
    pub classes: CharacterClasses,
    pub common_password: bool,
    pub breach_match: bool,
    pub pattern: Pattern,
    pub feedback: Vec<String>,
}

pub fn audit(password: &str, options: &AuditOptions) -> AuditReport {
    let characters: Vec<char> = password.chars().collect();
    let length = characters.len();
    let classes = CharacterClasses::detect(&characters);
    let common_password = is_common_password(password, options);
    let (pattern, effective_length) = detect_pattern(&characters);
    let pool_size = classes.pool_size();
    let mut entropy_bits = if pool_size == 0 || effective_length == 0 {
        0.0
    } else {
        effective_length as f64 * f64::from(pool_size).log2()
    };

    if common_password || options.breached {
        entropy_bits = 0.0;
    }

    let mut score = score_for_entropy(entropy_bits);
    if length < 8 {
        score = Score::VeryWeak;
    } else if length < 10 {
        score = score.min(Score::Weak);
    } else if length < 12 {
        score = score.min(Score::Fair);
    }
    if common_password || options.breached {
        score = Score::VeryWeak;
    }

    let feedback = build_feedback(length, classes, pattern, common_password, options.breached);

    AuditReport {
        score,
        entropy_bits,
        length,
        classes,
        common_password,
        breach_match: options.breached,
        pattern,
        feedback,
    }
}

fn normalize(password: &str) -> String {
    password.to_lowercase()
}

fn is_common_password(password: &str, options: &AuditOptions) -> bool {
    let normalized = normalize(password);
    let built_in = NORMALIZED_COMMON_PASSWORDS.get_or_init(|| {
        COMMON_PASSWORDS
            .iter()
            .map(|candidate| normalize(candidate))
            .collect()
    });
    built_in.contains(&normalized) || options.additional_common_passwords.contains(&normalized)
}

fn detect_pattern(characters: &[char]) -> (Pattern, usize) {
    if characters.len() < 4 {
        return (Pattern::None, characters.len());
    }
    if let Some(unit_length) = repeating_unit_length(characters) {
        return (Pattern::Repeated, unit_length);
    }
    if is_sequential(characters) {
        return (Pattern::Sequential, 2);
    }
    (Pattern::None, characters.len())
}

fn repeating_unit_length(characters: &[char]) -> Option<usize> {
    (1..=characters.len() / 2).find(|&unit_length| {
        characters.len() % unit_length == 0
            && characters
                .chunks(unit_length)
                .all(|chunk| chunk == &characters[..unit_length])
    })
}

fn is_sequential(characters: &[char]) -> bool {
    let ascending = characters
        .windows(2)
        .all(|pair| u32::from(pair[1]) == u32::from(pair[0]) + 1);
    let descending = characters
        .windows(2)
        .all(|pair| u32::from(pair[0]) == u32::from(pair[1]) + 1);
    ascending || descending
}

fn score_for_entropy(entropy_bits: f64) -> Score {
    match entropy_bits {
        value if value >= 80.0 => Score::Strong,
        value if value >= 60.0 => Score::Good,
        value if value >= 40.0 => Score::Fair,
        value if value >= 25.0 => Score::Weak,
        _ => Score::VeryWeak,
    }
}

fn build_feedback(
    length: usize,
    classes: CharacterClasses,
    pattern: Pattern,
    common_password: bool,
    breached: bool,
) -> Vec<String> {
    let mut feedback = Vec::new();
    if breached {
        feedback.push(
            "This password matches the supplied breach-hash list; choose a different password."
                .to_string(),
        );
    }
    if common_password {
        feedback.push("This password appears in a common-password list.".to_string());
    }
    if length == 0 {
        feedback.push("Enter a non-empty password.".to_string());
    } else if length < 12 {
        feedback.push("Use at least 12 characters; longer passphrases are better.".to_string());
    }
    if pattern != Pattern::None {
        feedback.push("Avoid repeated or sequential patterns.".to_string());
    }
    if classes.count() < 3 && length < 16 {
        feedback.push(
            "Consider adding unrelated words, uppercase letters, numbers, or symbols.".to_string(),
        );
    }
    if feedback.is_empty() {
        feedback.push(
            "No obvious weaknesses detected; keep this password unique and use a password manager."
                .to_string(),
        );
    }
    feedback
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_password_is_very_weak() {
        let report = audit("", &AuditOptions::default());
        assert_eq!(report.score, Score::VeryWeak);
        assert_eq!(report.entropy_bits, 0.0);
        assert_eq!(report.length, 0);
    }

    #[test]
    fn built_in_common_passwords_are_case_insensitive() {
        let report = audit("PaSsWoRd", &AuditOptions::default());
        assert!(report.common_password);
        assert_eq!(report.score, Score::VeryWeak);
        assert_eq!(report.entropy_bits, 0.0);
    }

    #[test]
    fn additional_common_passwords_are_supported() {
        let mut options = AuditOptions::default();
        options.add_common_password("Voltage-Horizon-7412!-Orbit");
        let report = audit("voltage-horizon-7412!-orbit", &options);
        assert!(report.common_password);
        assert_eq!(report.score, Score::VeryWeak);
    }

    #[test]
    fn breach_match_overrides_otherwise_strong_password() {
        let options = AuditOptions {
            breached: true,
            ..AuditOptions::default()
        };
        let report = audit("voltage-horizon-7412!-orbit", &options);
        assert!(report.breach_match);
        assert_eq!(report.score, Score::VeryWeak);
        assert_eq!(report.entropy_bits, 0.0);
    }

    #[test]
    fn long_unique_passphrase_can_be_strong() {
        let report = audit("voltage-horizon-7412!-orbit", &AuditOptions::default());
        assert_eq!(report.score, Score::Strong);
        assert!(!report.common_password);
        assert_eq!(report.pattern, Pattern::None);
    }

    #[test]
    fn repeated_patterns_reduce_entropy() {
        let report = audit("abababababab", &AuditOptions::default());
        assert_eq!(report.pattern, Pattern::Repeated);
        assert_eq!(report.score, Score::VeryWeak);
        assert!(report.entropy_bits < 10.0);
    }

    #[test]
    fn sequential_patterns_reduce_entropy() {
        let report = audit("abcdefgh", &AuditOptions::default());
        assert_eq!(report.pattern, Pattern::Sequential);
        assert_eq!(report.score, Score::VeryWeak);
        assert!(report.entropy_bits < 10.0);
    }

    #[test]
    fn short_passwords_are_capped() {
        let report = audit("A2!xQ9#z", &AuditOptions::default());
        assert_eq!(report.length, 8);
        assert_eq!(report.score, Score::Weak);
    }

    #[test]
    fn length_counts_unicode_characters() {
        let report = audit("🔐xY9!", &AuditOptions::default());
        assert_eq!(report.length, 5);
        assert!(report.classes.unicode);
    }
}
