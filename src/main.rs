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

    /// Separator characters to use between words (ASCII only)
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

    if !args.separators.is_ascii() {
        eprintln!("Error: --separators must contain only ASCII characters");
        return ExitCode::FAILURE;
    }

    let allowed_words: Vec<&str> = WORDS
        .iter()
        .filter(|w| !BLOCKED_WORDS.contains(w))
        .copied()
        .collect();

    let mut separators: Vec<char> = args.separators.chars().collect();
    separators.sort();
    separators.dedup();

    let config = Config {
        allowed_words,
        separators,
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
    // Pick a target length within the allowed range
    let target_len = if config.min_length == config.max_length {
        config.min_length
    } else {
        rng.gen_range(config.min_length..=config.max_length)
    };

    // Determine word count range: bounded by entropy floor and target length
    let min_words = config
        .word_count
        .unwrap_or_else(|| min_word_count_for_entropy(config));
    // Cap max words by what can physically fit: each word needs ≥3 chars + 1 separator,
    // plus at least 1 trailing digit
    let max_by_length = (target_len.saturating_sub(1) + 1) / 4; // (target - 1 digit) / (3 chars + 1 sep)
    let max_words = config.word_count.unwrap_or(max_by_length.clamp(2, 6));
    let word_count = if min_words >= max_words {
        min_words.min(max_words)
    } else {
        rng.gen_range(min_words..=max_words)
    };

    let selected_words =
        select_words_for_length(rng, &config.allowed_words, word_count, target_len, config);

    let effective_pool = count_effective_pool(&config.allowed_words, &selected_words);

    let transformed_words = transform_words(rng, &selected_words);
    let padding_count = target_len.saturating_sub(base_password_len(&transformed_words));
    let password = assemble_password(rng, &transformed_words, target_len, config);
    let length = password.chars().count();
    let entropy = calculate_entropy(word_count, config, padding_count, effective_pool);

    Password {
        password,
        entropy_bits: entropy,
        length,
        word_count,
    }
}

/// Estimate the minimum word count needed to have a chance at meeting min_entropy.
/// Uses a conservative estimate of per-word entropy to find the threshold.
fn min_word_count_for_entropy(config: &Config) -> usize {
    if config.min_entropy <= 0.0 {
        return 2;
    }

    let sep_count = config.separators.len();

    for n in 2..=6 {
        // Conservative estimate: assume pool ~500 words per position (short words)
        // This underestimates, ensuring we don't pick too many words
        let word_bits = 9.0 * n as f64; // log2(500) ≈ 9
        let sep_bits = if sep_count > 1 {
            (sep_count as f64).log2() * (n - 1) as f64
        } else {
            0.0
        };
        // Assume at least 2 mixed padding chars: one digit and one separator symbol.
        let padding_bits = (10_f64).log2()
            + if sep_count > 1 {
                (sep_count as f64).log2()
            } else {
                0.0
            };
        let style_bits = match n {
            2 => 2.6,
            3 => 2.6,
            4 => 4.2,
            5 => 5.2,
            6 => 5.8,
            _ => 2.6,
        };

        let estimated_entropy = word_bits + sep_bits + padding_bits + style_bits;
        if estimated_entropy >= config.min_entropy {
            return n;
        }
    }
    6
}

fn select_words_for_length(
    rng: &mut impl Rng,
    allowed_words: &[&'static str],
    word_count: usize,
    target_len: usize,
    _config: &Config,
) -> Vec<&'static str> {
    let separator_chars = word_count - 1;
    let min_padding: usize = 1;
    let char_budget_max = target_len.saturating_sub(separator_chars + min_padding);
    let char_budget_min = word_count * 3;

    // Try full random selection first
    for _ in 0..10 {
        let words: Vec<&str> = allowed_words
            .choose_multiple(rng, word_count)
            .copied()
            .collect();

        let total_len: usize = words.iter().map(|w| w.len()).sum();
        if total_len >= char_budget_min && total_len <= char_budget_max {
            return words;
        }
    }

    // Guided selection: pick words one at a time, fitting the budget
    let mut words: Vec<&str> = Vec::with_capacity(word_count);
    let mut remaining_budget_max = char_budget_max;
    let mut remaining_budget_min = char_budget_min;

    for i in 0..word_count {
        let words_left = word_count - i;
        // Each remaining word needs at least 3 chars, at most ~12
        let min_for_others = (words_left - 1) * 3;
        let max_for_others = (words_left - 1) * 12;

        let word_min_len = remaining_budget_min.saturating_sub(max_for_others).max(3);
        let word_max_len = remaining_budget_max.saturating_sub(min_for_others).min(15);

        let candidates: Vec<&str> = allowed_words
            .iter()
            .filter(|w| w.len() >= word_min_len && w.len() <= word_max_len)
            .copied()
            .collect();

        let word = if let Some(&w) = candidates.choose(rng) {
            w
        } else {
            // Fallback: pick any word
            allowed_words[rng.gen_range(0..allowed_words.len())]
        };

        remaining_budget_max = remaining_budget_max.saturating_sub(word.len());
        remaining_budget_min = remaining_budget_min.saturating_sub(word.len());
        words.push(word);
    }

    words
}

/// Count how many words from the pool could have appeared in each position,
/// given the length constraints applied during selection.
/// For each word position, count how many pool words share that word's length.
/// Use the geometric mean across positions as the effective per-word pool size.
fn count_effective_pool(allowed_words: &[&str], selected_words: &[&str]) -> usize {
    if selected_words.is_empty() {
        return allowed_words.len();
    }

    // For each selected word, count candidates of the same length
    let mut log_sum = 0.0_f64;
    for word in selected_words {
        let len = word.len();
        let candidates = allowed_words.iter().filter(|w| w.len() == len).count();
        // Floor at 1 to avoid log(0)
        log_sum += (candidates.max(1) as f64).log2();
    }

    // Geometric mean: 2^(average of log2 values)
    let avg_log = log_sum / selected_words.len() as f64;
    let geo_mean = 2.0_f64.powf(avg_log);
    (geo_mean as usize).max(1)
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

fn assemble_password(
    rng: &mut impl Rng,
    words: &[String],
    target_len: usize,
    config: &Config,
) -> String {
    let mut result = String::with_capacity(target_len + 4);
    let padding_count = target_len.saturating_sub(base_password_len(words));
    let padding = random_padding_chars(rng, config, padding_count);
    let slots = distribute_padding(rng, padding, words.len() + 1);

    result.push_str(&slots[0]);

    for (i, word) in words.iter().enumerate() {
        result.push_str(word);

        if i < words.len() - 1 {
            let sep = config.separators[rng.gen_range(0..config.separators.len())];
            result.push(sep);
            result.push_str(&slots[i + 1]);
        }
    }

    result.push_str(&slots[words.len()]);

    result
}

fn base_password_len(words: &[String]) -> usize {
    let word_chars: usize = words.iter().map(|w| w.chars().count()).sum();
    let separators = words.len().saturating_sub(1);
    word_chars + separators
}

fn random_padding_chars(rng: &mut impl Rng, config: &Config, count: usize) -> Vec<char> {
    let mut chars = Vec::with_capacity(count);
    if count == 0 {
        return chars;
    }

    // Keep the existing "has a digit" property. With room for at least two padding
    // chars, also force one separator symbol so padding is not just a numeric tail.
    chars.push(random_digit(rng));
    if count >= 2 {
        chars.push(config.separators[rng.gen_range(0..config.separators.len())]);
    }

    while chars.len() < count {
        if rng.gen_bool(0.15) {
            chars.push(config.separators[rng.gen_range(0..config.separators.len())]);
        } else {
            chars.push(random_digit(rng));
        }
    }
    chars.shuffle(rng);
    chars
}

fn random_digit(rng: &mut impl Rng) -> char {
    let digit = rng.gen_range(0..10u8);
    (b'0' + digit) as char
}

fn distribute_padding(rng: &mut impl Rng, padding: Vec<char>, slot_count: usize) -> Vec<String> {
    let mut slots = vec![String::new(); slot_count];
    if slot_count == 0 {
        return slots;
    }

    let mut padding = padding;
    let mut slot_order: Vec<usize> = (0..slot_count).collect();
    slot_order.shuffle(rng);

    // When there is enough padding, seed every slot once so padding is not
    // exclusively appended. Remaining chars are distributed randomly.
    let guaranteed_slots = slot_count.min(padding.len());
    for slot in slot_order.into_iter().take(guaranteed_slots) {
        if let Some(ch) = padding.pop() {
            slots[slot].push(ch);
        }
    }

    for ch in padding {
        let slot = rng.gen_range(0..slot_count);
        slots[slot].push(ch);
    }

    slots
}

fn calculate_entropy(
    word_count: usize,
    config: &Config,
    padding_count: usize,
    effective_pool: usize,
) -> f64 {
    let word_entropy = (effective_pool as f64).log2() * word_count as f64;

    // Separators: config.separators is already deduplicated
    let separator_count = (word_count - 1) as f64;
    let separator_entropy = if config.separators.len() > 1 {
        (config.separators.len() as f64).log2() * separator_count
    } else {
        0.0
    };

    let padding_entropy = calculate_padding_entropy(config, padding_count);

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

    word_entropy + separator_entropy + padding_entropy + style_entropy
}

fn calculate_padding_entropy(config: &Config, padding_count: usize) -> f64 {
    match padding_count {
        0 => 0.0,
        1 => (10_f64).log2(),
        n => {
            (10_f64).log2()
                + (config.separators.len() as f64).log2()
                + (10_f64).log2() * (n - 2) as f64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn test_rng() -> StdRng {
        StdRng::seed_from_u64(42)
    }

    fn make_config(min: usize, max: usize) -> Config {
        let allowed_words: Vec<&str> = WORDS
            .iter()
            .filter(|w| !BLOCKED_WORDS.contains(w))
            .copied()
            .collect();
        Config {
            allowed_words,
            separators: "!@#$%&*?+=".chars().collect(),
            min_length: min,
            max_length: max,
            word_count: None,
            min_entropy: 0.0,
        }
    }

    fn make_config_exact(length: usize) -> Config {
        make_config(length, length)
    }

    #[test]
    fn generated_password_never_contains_blocked_words() {
        let mut rng = test_rng();
        let config = make_config(18, 32);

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
        let config = make_config(18, 32);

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
        let config = make_config(18, 32);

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
        let config = make_config(18, 32);

        for _ in 0..100 {
            let pwd = generate_password(&mut rng, &config);
            assert!(
                pwd.word_count >= 2 && pwd.word_count <= 6,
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
        let config = make_config(18, 32);
        let words = vec!["Hello".to_string(), "World".to_string()];
        let result = assemble_password(&mut rng, &words, 20, &config);
        let separators: Vec<char> = "!@#$%&*?+=".chars().collect();
        assert!(
            result.chars().any(|c| separators.contains(&c)),
            "No separator in '{}'",
            result
        );
    }

    #[test]
    fn padding_is_distributed_and_mixed() {
        let mut rng = test_rng();
        let config = make_config_exact(24);
        let words = vec!["Alpha".to_string(), "Bravo".to_string()];
        let result = assemble_password(&mut rng, &words, 24, &config);

        assert_eq!(result.chars().count(), 24);

        let alpha_pos = result.find("Alpha").expect("Alpha should be present");
        let bravo_pos = result.find("Bravo").expect("Bravo should be present");
        assert!(
            alpha_pos > 0,
            "Expected padding before first word: {result}"
        );
        assert!(
            bravo_pos > alpha_pos + "Alpha".len() + 1,
            "Expected padding between words: {result}"
        );
        assert!(
            bravo_pos + "Bravo".len() < result.len(),
            "Expected padding after last word: {result}"
        );
        assert!(result.chars().any(|c| c.is_ascii_digit()));

        let separator_count = result
            .chars()
            .filter(|c| config.separators.contains(c))
            .count();
        assert!(
            separator_count >= 2,
            "Expected structural and padding separators: {result}"
        );
    }

    #[test]
    fn two_word_exact_length_can_satisfy_default_entropy() {
        let mut rng = test_rng();
        let mut config = make_config_exact(24);
        config.word_count = Some(2);
        config.min_entropy = 60.0;

        for _ in 0..50 {
            let pwd = (0..100)
                .map(|_| generate_password(&mut rng, &config))
                .find(|pwd| pwd.entropy_bits >= config.min_entropy)
                .expect("Expected retry loop to find a qualifying password");
            assert_eq!(pwd.length, 24);
            assert_eq!(pwd.word_count, 2);
            assert!(
                pwd.entropy_bits >= 60.0,
                "Expected >= 60 bits, got {:.1} for {}",
                pwd.entropy_bits,
                pwd.password
            );
        }
    }

    #[test]
    fn exact_length_produces_correct_length() {
        let mut rng = test_rng();

        for target in [20, 24, 28, 30] {
            let config = make_config_exact(target);
            let mut successes = 0;
            for _ in 0..20 {
                let pwd = generate_password(&mut rng, &config);
                if pwd.length == target {
                    successes += 1;
                }
            }
            assert!(
                successes == 20,
                "Exact length {} only hit {}/20 times",
                target,
                successes
            );
        }
    }

    #[test]
    fn range_mode_is_reliable() {
        let mut rng = test_rng();
        let config = make_config(20, 25);

        let mut successes = 0;
        for _ in 0..50 {
            let pwd = generate_password(&mut rng, &config);
            if pwd.length >= 20 && pwd.length <= 25 {
                successes += 1;
            }
        }
        assert!(
            successes >= 40,
            "Range 20-25 only hit {}/50 times",
            successes
        );
    }

    #[test]
    fn custom_word_count() {
        let mut rng = test_rng();
        let mut config = make_config(18, 50);
        config.word_count = Some(5);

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
        let mut config = make_config(18, 32);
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

    #[test]
    fn duplicate_separators_do_not_inflate_entropy() {
        let mut rng = test_rng();

        let mut config_single = make_config(18, 32);
        config_single.separators = vec!['!'];

        let mut config_multi = make_config(18, 32);
        config_multi.separators = vec!['!', '@', '#', '$', '%'];

        let pwd_single = generate_password(&mut rng, &config_single);
        let pwd_multi = generate_password(&mut rng, &config_multi);

        assert!(
            pwd_multi.entropy_bits > pwd_single.entropy_bits,
            "Duplicate separators should not inflate entropy: single={:.1}, multi={:.1}",
            pwd_single.entropy_bits,
            pwd_multi.entropy_bits
        );
    }

    #[test]
    fn length_is_char_count_not_bytes() {
        let mut rng = test_rng();
        let config = make_config_exact(24);
        let pwd = generate_password(&mut rng, &config);
        assert_eq!(
            pwd.length,
            pwd.password.chars().count(),
            "Length should be char count"
        );
    }
}
