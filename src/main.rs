use std::fmt::Write;
use std::process::ExitCode;

use clap::Parser;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::Serialize;

mod wordlist;
use wordlist::WORDS;

const BLOCKED_WORDS: &[&str] = &[
    "analog",
    "adi",
    "analogdevices",
    "devices",
    "autism",
    "rape",
    "nazi",
    "fuck",
    "shit",
    "damn",
    "hell",
    "ass",
    "dick",
    "cock",
    "pussy",
    "tit",
    "bitch",
    "bastard",
    "retard",
    "cunt",
    "fag",
    "suicide",
    "kill",
    "death",
    "murder",
    "slave",
    "nigger",
    "spic",
    "chink",
];

#[derive(Parser, Debug)]
#[command(name = "pwgen", version)]
#[command(about = "Generate secure, memorable passwords", long_about = None)]
struct Args {
    /// Number of passwords to generate
    #[arg(short, long, default_value_t = 1)]
    count: usize,

    /// Exact password length (mutually exclusive with --min-length/--max-length)
    #[arg(short = 'l', long)]
    length: Option<usize>,

    /// Minimum password length
    #[arg(long, default_value_t = 18)]
    min_length: usize,

    /// Maximum password length
    #[arg(long, default_value_t = 32)]
    max_length: usize,

    /// Number of words to use (2-6)
    #[arg(short, long)]
    words: Option<usize>,

    /// Separator characters to use between words
    #[arg(long, default_value = "!@#$%&*?+=")]
    separators: String,

    /// Output as JSON
    #[arg(short, long)]
    json: bool,

    /// Show metadata (length, entropy, word count)
    #[arg(short, long)]
    metadata: bool,

    /// Minimum entropy bits (60+ recommended for diceware-style passwords)
    #[arg(long, default_value_t = 60.0)]
    min_entropy: f64,
}

#[derive(Serialize, Debug)]
struct Password {
    password: String,
    entropy_bits: f64,
    length: usize,
    word_count: usize,
}

struct Config {
    allowed_words: Vec<&'static str>,
    separators: Vec<char>,
    target_length: Option<usize>,
    min_length: usize,
    max_length: usize,
    word_count: Option<usize>,
    min_entropy: f64,
}

fn main() -> ExitCode {
    let args = Args::parse();

    if let Some(len) = args.length {
        if len < 8 {
            eprintln!("Error: --length must be at least 8");
            return ExitCode::FAILURE;
        }
        if args.min_length != 18 || args.max_length != 32 {
            eprintln!("Error: --length cannot be combined with --min-length or --max-length");
            return ExitCode::FAILURE;
        }
    }

    if args.length.is_none() && args.min_length > args.max_length {
        eprintln!(
            "Error: --min-length ({}) cannot exceed --max-length ({})",
            args.min_length, args.max_length
        );
        return ExitCode::FAILURE;
    }

    if args.count > 10_000 {
        eprintln!("Error: --count cannot exceed 10000");
        return ExitCode::FAILURE;
    }

    if !args.min_entropy.is_finite() || args.min_entropy < 0.0 {
        eprintln!("Error: --min-entropy must be a finite non-negative number");
        return ExitCode::FAILURE;
    }

    if let Some(w) = args.words {
        if !(2..=6).contains(&w) {
            eprintln!("Error: --words must be between 2 and 6");
            return ExitCode::FAILURE;
        }
    }

    if args.separators.is_empty() {
        eprintln!("Error: --separators must not be empty");
        return ExitCode::FAILURE;
    }

    let allowed_words: Vec<&str> = WORDS
        .iter()
        .filter(|w| !BLOCKED_WORDS.contains(w))
        .copied()
        .collect();

    let config = Config {
        allowed_words,
        separators: args.separators.chars().collect(),
        target_length: args.length,
        min_length: args.length.unwrap_or(args.min_length),
        max_length: args.length.unwrap_or(args.max_length),
        word_count: args.words,
        min_entropy: args.min_entropy,
    };

    let mut passwords = Vec::with_capacity(args.count);
    let mut rng = rand::thread_rng();

    for _ in 0..args.count {
        let max_attempts = 100;
        let mut generated = false;

        for _ in 0..max_attempts {
            let result = generate_password(&mut rng, &config);

            if result.entropy_bits >= config.min_entropy
                && result.length >= config.min_length
                && result.length <= config.max_length
            {
                passwords.push(result);
                generated = true;
                break;
            }
        }

        if !generated {
            eprintln!(
                "Error: Could not generate password meeting constraints after {} attempts",
                max_attempts
            );
            return ExitCode::FAILURE;
        }
    }

    if args.json {
        match serde_json::to_string_pretty(&passwords) {
            Ok(json) => println!("{}", json),
            Err(e) => {
                eprintln!("Error: Failed to serialize output: {}", e);
                return ExitCode::FAILURE;
            }
        }
    } else if args.metadata {
        for pwd in &passwords {
            println!(
                "{} (length: {}, words: {}, entropy: {:.1} bits)",
                pwd.password, pwd.length, pwd.word_count, pwd.entropy_bits
            );
        }
    } else {
        for pwd in &passwords {
            println!("{}", pwd.password);
        }
    }

    ExitCode::SUCCESS
}

fn generate_password(rng: &mut impl Rng, config: &Config) -> Password {
    let word_count = config.word_count.unwrap_or(rng.gen_range(2..=4));

    let selected_words = if config.target_length.is_some() {
        select_words_for_length(rng, &config.allowed_words, word_count, config)
    } else {
        config
            .allowed_words
            .choose_multiple(rng, word_count)
            .copied()
            .collect()
    };

    let transformed_words = transform_words(rng, &selected_words);
    let password = assemble_password(rng, &transformed_words, config);
    let length = password.len();
    let digit_count = password.chars().filter(|c| c.is_ascii_digit()).count();
    let entropy = calculate_entropy(word_count, config, digit_count);

    Password {
        password,
        entropy_bits: entropy,
        length,
        word_count,
    }
}

fn select_words_for_length(
    rng: &mut impl Rng,
    allowed_words: &[&'static str],
    word_count: usize,
    config: &Config,
) -> Vec<&'static str> {
    let target = config.target_length.unwrap_or(config.min_length);
    // Budget for word characters: target - separators - at least 1 digit
    let separator_chars = word_count - 1;
    let max_digits = 6;
    let min_digits = 1;
    let char_budget_max = target.saturating_sub(separator_chars + min_digits);
    let char_budget_min = target.saturating_sub(separator_chars + max_digits);

    // Pick (word_count - 1) words randomly, then choose the last to fit
    for _ in 0..50 {
        let mut words: Vec<&str> = allowed_words
            .choose_multiple(rng, word_count)
            .copied()
            .collect();

        let total_len: usize = words.iter().map(|w| w.len()).sum();

        if total_len >= char_budget_min && total_len <= char_budget_max {
            return words;
        }

        // Guided retry: replace the last word with one that fits
        let current_without_last: usize = words[..word_count - 1].iter().map(|w| w.len()).sum();
        let needed_min = char_budget_min.saturating_sub(current_without_last);
        let needed_max = char_budget_max.saturating_sub(current_without_last);

        let candidates: Vec<&str> = allowed_words
            .iter()
            .filter(|w| w.len() >= needed_min && w.len() <= needed_max)
            .copied()
            .collect();

        if let Some(&replacement) = candidates.choose(rng) {
            *words.last_mut().unwrap() = replacement;
            return words;
        }
    }

    // Fallback: random selection (will be filtered by retry loop)
    allowed_words
        .choose_multiple(rng, word_count)
        .copied()
        .collect()
}

fn transform_words(rng: &mut impl Rng, words: &[&str]) -> Vec<String> {
    let mut styles: [u8; 3] = [0, 1, 2]; // 0=CAPS, 1=lower, 2=Title
    styles.shuffle(rng);

    let assigned: Vec<u8> = if words.len() >= 4 {
        let repeat_style = styles[rng.gen_range(0..3)];
        let mut result: Vec<u8> = styles.to_vec();
        for _ in 3..words.len() {
            result.push(repeat_style);
        }
        result.shuffle(rng);
        // Ensure no adjacent duplicates
        for _ in 0..20 {
            let mut has_adjacent = false;
            for i in 0..result.len() - 1 {
                if result[i] == result[i + 1] {
                    has_adjacent = true;
                    break;
                }
            }
            if !has_adjacent {
                break;
            }
            result.shuffle(rng);
        }
        result
    } else {
        styles[..words.len()].to_vec()
    };

    words
        .iter()
        .enumerate()
        .map(|(i, word)| match assigned[i] {
            0 => word.to_uppercase(),
            1 => word.to_lowercase(),
            _ => {
                let mut chars = word.chars();
                match chars.next() {
                    None => String::new(),
                    Some(first) => {
                        let mut s = first.to_uppercase().collect::<String>();
                        s.push_str(chars.as_str());
                        s
                    }
                }
            }
        })
        .collect()
}

fn assemble_password(rng: &mut impl Rng, words: &[String], config: &Config) -> String {
    let mut result = String::with_capacity(config.max_length);

    for (i, word) in words.iter().enumerate() {
        result.push_str(word);

        if i < words.len() - 1 {
            let sep = config.separators[rng.gen_range(0..config.separators.len())];
            result.push(sep);
        }
    }

    // Determine how many digits to append
    if let Some(target) = config.target_length {
        let digits_needed = target.saturating_sub(result.len());
        if digits_needed > 0 {
            write_n_random_digits(rng, &mut result, digits_needed);
        }
    } else {
        // Original behavior: random number with 50% chance between words already handled above
        // For range mode, add 1-4 random digits
        write_random_number(rng, &mut result);
    }

    result
}

fn write_n_random_digits(rng: &mut impl Rng, buf: &mut String, count: usize) {
    for _ in 0..count {
        let digit = rng.gen_range(0..10u8);
        buf.push((b'0' + digit) as char);
    }
}

fn write_random_number(rng: &mut impl Rng, buf: &mut String) {
    let num_len = rng.gen_range(1..=4);
    let num: u32 = match num_len {
        1 => rng.gen_range(0..10),
        2 => rng.gen_range(10..100),
        3 => rng.gen_range(100..1000),
        _ => rng.gen_range(1000..10000),
    };
    let _ = write!(buf, "{}", num);
}

fn calculate_entropy(word_count: usize, config: &Config, digit_count: usize) -> f64 {
    let pool_size = config.allowed_words.len();
    let word_entropy = (pool_size as f64).log2() * word_count as f64;

    // Separators: one between each word pair
    let separator_count = (word_count - 1) as f64;
    let separator_entropy = (config.separators.len() as f64).log2() * separator_count;

    // Number entropy depends on mode
    let number_entropy = if config.target_length.is_some() {
        // Exact-length mode: each digit is uniform 0-9
        (10_f64).log2() * digit_count as f64
    } else {
        // Range mode: non-uniform distribution, ~11 bits
        11.0
    };

    // Capitalization styles
    let style_arrangements: f64 = match word_count {
        2 => 6.0,
        3 => 6.0,
        4 => 18.0,
        5 => 36.0,
        6 => 54.0,
        _ => 6.0,
    };
    let style_entropy = style_arrangements.log2();

    word_entropy + separator_entropy + number_entropy + style_entropy
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn test_rng() -> StdRng {
        StdRng::seed_from_u64(42)
    }

    fn test_config() -> Config {
        let allowed_words: Vec<&str> = WORDS
            .iter()
            .filter(|w| !BLOCKED_WORDS.contains(w))
            .copied()
            .collect();
        Config {
            allowed_words,
            separators: "!@#$%&*?+=".chars().collect(),
            target_length: None,
            min_length: 18,
            max_length: 32,
            word_count: None,
            min_entropy: 60.0,
        }
    }

    fn test_config_exact(length: usize) -> Config {
        let allowed_words: Vec<&str> = WORDS
            .iter()
            .filter(|w| !BLOCKED_WORDS.contains(w))
            .copied()
            .collect();
        Config {
            allowed_words,
            separators: "!@#$%&*?+=".chars().collect(),
            target_length: Some(length),
            min_length: length,
            max_length: length,
            word_count: None,
            min_entropy: 0.0,
        }
    }

    #[test]
    fn generated_password_never_contains_blocked_words() {
        let mut rng = test_rng();
        let config = test_config();

        for _ in 0..100 {
            let pwd = generate_password(&mut rng, &config);
            let lower = pwd.password.to_lowercase();
            for blocked in BLOCKED_WORDS {
                assert!(
                    !lower
                        .split(|c: char| !c.is_alphabetic())
                        .any(|w| w == *blocked),
                    "Password '{}' contains blocked word '{}'",
                    pwd.password,
                    blocked
                );
            }
        }
    }

    #[test]
    fn generated_password_always_has_digit() {
        let mut rng = test_rng();
        let config = test_config();

        for _ in 0..100 {
            let pwd = generate_password(&mut rng, &config);
            assert!(
                pwd.password.chars().any(|c| c.is_ascii_digit()),
                "Password '{}' has no digit",
                pwd.password
            );
        }
    }

    #[test]
    fn entropy_is_reasonable() {
        let mut rng = test_rng();
        let config = test_config();

        for _ in 0..50 {
            let pwd = generate_password(&mut rng, &config);
            assert!(
                pwd.entropy_bits > 30.0,
                "Entropy {:.1} too low for '{}'",
                pwd.entropy_bits,
                pwd.password
            );
            assert!(
                pwd.entropy_bits < 200.0,
                "Entropy {:.1} unreasonably high for '{}'",
                pwd.entropy_bits,
                pwd.password
            );
        }
    }

    #[test]
    fn word_count_in_range() {
        let mut rng = test_rng();
        let config = test_config();

        for _ in 0..100 {
            let pwd = generate_password(&mut rng, &config);
            assert!(
                pwd.word_count >= 2 && pwd.word_count <= 4,
                "Word count {} out of range",
                pwd.word_count
            );
        }
    }

    #[test]
    fn transform_words_no_adjacent_duplicates_for_four_words() {
        let mut rng = test_rng();
        let words: Vec<&str> = vec!["alpha", "bravo", "charlie", "delta"];

        for _ in 0..100 {
            let transformed = transform_words(&mut rng, &words);
            for i in 0..transformed.len() - 1 {
                let style_a = categorize_style(&transformed[i]);
                let style_b = categorize_style(&transformed[i + 1]);
                assert_ne!(
                    style_a, style_b,
                    "Adjacent duplicate styles in {:?}",
                    transformed
                );
            }
        }
    }

    fn categorize_style(word: &str) -> u8 {
        if word.chars().all(|c| c.is_uppercase() || !c.is_alphabetic()) {
            0
        } else if word.chars().all(|c| c.is_lowercase() || !c.is_alphabetic()) {
            1
        } else {
            2
        }
    }

    #[test]
    fn assemble_password_contains_separators() {
        let mut rng = test_rng();
        let config = test_config();
        let words = vec!["Hello".to_string(), "World".to_string()];
        let result = assemble_password(&mut rng, &words, &config);
        let separators: Vec<char> = "!@#$%&*?+=".chars().collect();
        assert!(
            result.chars().any(|c| separators.contains(&c)),
            "No separator in '{}'",
            result
        );
    }

    #[test]
    fn exact_length_produces_correct_length() {
        let mut rng = test_rng();

        for target in [20, 24, 28, 30] {
            let config = test_config_exact(target);
            let mut successes = 0;
            for _ in 0..20 {
                let pwd = generate_password(&mut rng, &config);
                if pwd.length == target {
                    successes += 1;
                }
            }
            assert!(
                successes >= 15,
                "Exact length {} only hit {}/20 times",
                target,
                successes
            );
        }
    }

    #[test]
    fn custom_word_count() {
        let mut rng = test_rng();
        let mut config = test_config();
        config.word_count = Some(5);
        config.max_length = 50;

        for _ in 0..50 {
            let pwd = generate_password(&mut rng, &config);
            assert_eq!(
                pwd.word_count, 5,
                "Expected 5 words, got {}",
                pwd.word_count
            );
        }
    }

    #[test]
    fn custom_separators() {
        let mut rng = test_rng();
        let mut config = test_config();
        config.separators = vec!['.', '-', '_'];

        for _ in 0..50 {
            let pwd = generate_password(&mut rng, &config);
            let has_custom_sep = pwd.password.chars().any(|c| ".-_".contains(c));
            let has_default_sep = pwd.password.chars().any(|c| "!@#$%&*?+=".contains(c));
            assert!(has_custom_sep, "No custom separator in '{}'", pwd.password);
            assert!(
                !has_default_sep,
                "Default separator leaked into '{}'",
                pwd.password
            );
        }
    }
}
