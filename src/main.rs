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

    /// Minimum password length
    #[arg(long, default_value_t = 18)]
    min_length: usize,

    /// Maximum password length
    #[arg(long, default_value_t = 32)]
    max_length: usize,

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

fn main() -> ExitCode {
    let args = Args::parse();

    if args.min_length > args.max_length {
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

    let allowed_words: Vec<&str> = WORDS
        .iter()
        .filter(|w| !BLOCKED_WORDS.contains(w))
        .copied()
        .collect();

    let mut passwords = Vec::with_capacity(args.count);
    let mut rng = rand::thread_rng();

    for _ in 0..args.count {
        let max_attempts = 100;
        let mut generated = false;

        for _ in 0..max_attempts {
            let result = generate_password(&mut rng, &allowed_words);

            if result.entropy_bits >= args.min_entropy
                && result.length >= args.min_length
                && result.length <= args.max_length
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

fn generate_password(rng: &mut impl Rng, allowed_words: &[&str]) -> Password {
    let word_count = rng.gen_range(2..=4);
    let selected_words: Vec<&str> = allowed_words
        .choose_multiple(rng, word_count)
        .copied()
        .collect();

    let transformed_words = transform_words(rng, &selected_words);
    let password = assemble_password(rng, &transformed_words);
    let length = password.len();
    let entropy = calculate_entropy(&password, word_count, allowed_words.len());

    Password {
        password,
        entropy_bits: entropy,
        length,
        word_count,
    }
}

fn transform_words(rng: &mut impl Rng, words: &[&str]) -> Vec<String> {
    let mut styles: [u8; 3] = [0, 1, 2]; // 0=CAPS, 1=lower, 2=Title
    styles.shuffle(rng);

    let assigned: Vec<u8> = if words.len() == 4 {
        let repeat_style = styles[rng.gen_range(0..3)];
        let mut result = [styles[0], styles[1], styles[2], repeat_style];
        result.shuffle(rng);
        // Ensure no adjacent duplicates
        for _ in 0..10 {
            let mut has_adjacent = false;
            for i in 0..3 {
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
        result.to_vec()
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

fn assemble_password(rng: &mut impl Rng, words: &[String]) -> String {
    let separators = ['!', '@', '#', '$', '%', '&', '*', '?', '+', '='];
    let mut result = String::with_capacity(32);
    let mut has_digit = false;

    for (i, word) in words.iter().enumerate() {
        result.push_str(word);

        if i < words.len() - 1 {
            let sep = separators[rng.gen_range(0..separators.len())];
            result.push(sep);

            if rng.gen_bool(0.5) {
                write_random_number(rng, &mut result);
                has_digit = true;
            }
        }
    }

    if !has_digit {
        write_random_number(rng, &mut result);
    }

    result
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

fn calculate_entropy(password: &str, word_count: usize, pool_size: usize) -> f64 {
    let word_entropy = (pool_size as f64).log2() * word_count as f64;

    // Separators: 10 possible chars, one between each word pair
    let separator_count = (word_count - 1) as f64;
    let separator_entropy = (10_f64).log2() * separator_count;

    // Numbers: length chosen uniformly 1-4, then value in range.
    // Shannon entropy of the non-uniform distribution over 10000 outcomes:
    // H = -(10*(1/40)*log2(1/40) + 90*(1/360)*log2(1/360)
    //     + 900*(1/3600)*log2(1/3600) + 9000*(1/36000)*log2(1/36000))
    // H ≈ 11.0 bits (vs 13.3 for uniform). Use conservative value.
    let number_entropy = 11.0;

    // Capitalization: for 2-3 words, styles are a permutation of [0,1,2] (3!=6 arrangements).
    // For 4 words, one style repeats with no-adjacent constraint (~18 valid arrangements).
    let style_arrangements: f64 = match word_count {
        2 => 6.0,  // P(3,2) = 6
        3 => 6.0,  // P(3,3) = 6
        4 => 18.0, // empirically: 3 choices for repeat × ~6 valid placements
        _ => 6.0,
    };
    let style_entropy = style_arrangements.log2();

    let structural_entropy = word_entropy + separator_entropy + number_entropy + style_entropy;

    // Also compute character-level entropy as a sanity floor
    let (mut has_lower, mut has_upper, mut has_digit, mut has_special) =
        (false, false, false, false);
    for c in password.chars() {
        if c.is_ascii_lowercase() {
            has_lower = true;
        } else if c.is_ascii_uppercase() {
            has_upper = true;
        } else if c.is_ascii_digit() {
            has_digit = true;
        } else {
            has_special = true;
        }
        if has_lower && has_upper && has_digit && has_special {
            break;
        }
    }
    let mut charset_size: u32 = 0;
    if has_lower {
        charset_size += 26;
    }
    if has_upper {
        charset_size += 26;
    }
    if has_digit {
        charset_size += 10;
    }
    if has_special {
        charset_size += 32;
    }

    let char_entropy = if charset_size > 0 {
        (charset_size as f64).log2() * password.len() as f64
    } else {
        0.0
    };

    // Use the conservative estimate: structural entropy is the true model,
    // but character entropy provides a floor for unusual cases
    structural_entropy.min(char_entropy).max(word_entropy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn test_rng() -> StdRng {
        StdRng::seed_from_u64(42)
    }

    fn test_allowed_words() -> Vec<&'static str> {
        WORDS
            .iter()
            .filter(|w| !BLOCKED_WORDS.contains(w))
            .copied()
            .collect()
    }

    #[test]
    fn generated_password_never_contains_blocked_words() {
        let mut rng = test_rng();
        let allowed = test_allowed_words();

        for _ in 0..100 {
            let pwd = generate_password(&mut rng, &allowed);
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
        let allowed = test_allowed_words();

        for _ in 0..100 {
            let pwd = generate_password(&mut rng, &allowed);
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
        let allowed = test_allowed_words();

        for _ in 0..50 {
            let pwd = generate_password(&mut rng, &allowed);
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
        let allowed = test_allowed_words();

        for _ in 0..100 {
            let pwd = generate_password(&mut rng, &allowed);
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
        let words = vec!["Hello".to_string(), "World".to_string()];
        let result = assemble_password(&mut rng, &words);
        let separators = ['!', '@', '#', '$', '%', '&', '*', '?', '+', '='];
        assert!(
            result.chars().any(|c| separators.contains(&c)),
            "No separator in '{}'",
            result
        );
    }

    #[test]
    fn calculate_entropy_uses_actual_pool_size() {
        let entropy_full = calculate_entropy("Test!123word", 2, 7776);
        let entropy_small = calculate_entropy("Test!123word", 2, 1000);
        assert!(
            entropy_full > entropy_small,
            "Larger pool should yield higher entropy"
        );
    }
}
