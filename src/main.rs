use clap::Parser;
use rand::Rng;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};

mod wordlist;
use wordlist::WORDS;

// Blocked words: sensitive/offensive terms inappropriate for workplace passwords
const BLOCKED_WORDS: &[&str] = &[
    "analog", "adi", "analogdevices", "devices", "autism", "rape", "nazi", "fuck", "shit", "damn", "hell", "ass", "dick",
    "cock", "pussy", "tit", "bitch", "bastard", "retard", "cunt", "fag",
    "suicide", "kill", "death", "murder", "slave", "nigger", "spic", "chink"
];

#[derive(Parser, Debug)]
#[command(name = "pwgen")]
#[command(about = "Generate secure, memorable passwords", long_about = None)]
struct Args {
    /// Number of passwords to generate
    #[arg(short, long, default_value_t = 1)]
    count: usize,

    /// Minimum password length
    #[arg(long, default_value_t = 18)]
    min_length: usize,

    /// Maximum password length
    #[arg(long, default_value_t = 28)]
    max_length: usize,

    /// Output as JSON
    #[arg(short, long)]
    json: bool,

    /// Show metadata (length, entropy, word count)
    #[arg(short, long)]
    metadata: bool,

    /// Minimum entropy bits
    #[arg(long, default_value_t = 80.0)]
    min_entropy: f64,
}

#[derive(Serialize, Deserialize, Debug)]
struct Password {
    password: String,
    entropy_bits: f64,
    length: usize,
    word_count: usize,
}

fn main() {
    let args = Args::parse();

    let mut passwords = Vec::new();
    let mut rng = rand::thread_rng();

    for _ in 0..args.count {
        let mut attempts = 0;
        let max_attempts = 100;

        loop {
            attempts += 1;
            if attempts > max_attempts {
                eprintln!("Warning: Could not generate password meeting all criteria after {} attempts", max_attempts);
                break;
            }

            let password_result = generate_password(&mut rng, args.min_length, args.max_length);

            if password_result.entropy_bits >= args.min_entropy
                && password_result.length >= args.min_length
                && password_result.length <= args.max_length {
                passwords.push(password_result);
                break;
            }
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&passwords).unwrap());
    } else if args.metadata {
        for pwd in passwords.iter() {
            println!("{} (length: {}, words: {}, entropy: {:.1} bits)",
                pwd.password, pwd.length, pwd.word_count, pwd.entropy_bits);
        }
    } else {
        for pwd in passwords.iter() {
            println!("{}", pwd.password);
        }
    }
}

fn generate_password(rng: &mut impl Rng, _min_len: usize, _max_len: usize) -> Password {
    // Filter out blocked words
    let allowed_words: Vec<&str> = WORDS.iter()
        .filter(|w| !BLOCKED_WORDS.contains(w))
        .copied()
        .collect();

    // Randomly choose 2-4 words
    let word_count = rng.gen_range(2..=4);
    let selected_words: Vec<String> = allowed_words
        .choose_multiple(rng, word_count)
        .map(|s| s.to_string())
        .collect();

    // Apply random transformations to each word (ensuring variety)
    let transformed_words = transform_words(rng, &selected_words);

    // Build password with separators between words
    let password = assemble_password(rng, &transformed_words);

    // Calculate entropy
    let entropy = calculate_entropy(&password, word_count);

    Password {
        password: password.clone(),
        entropy_bits: entropy,
        length: password.len(),
        word_count,
    }
}

fn transform_words(rng: &mut impl Rng, words: &[String]) -> Vec<String> {
    // Assign unique capitalization styles, ensuring no duplicates
    let mut styles = vec![0, 1, 2]; // 0=CAPS, 1=lower, 2=Title
    styles.shuffle(rng);

    // For 4 words, duplicate one style but ensure it's not adjacent
    let available_styles = if words.len() == 4 {
        let repeat_style = styles[rng.gen_range(0..3)];
        let mut result = styles.clone();
        result.push(repeat_style);

        // Ensure the duplicate isn't adjacent - swap if needed
        if result[2] == result[3] {
            result.swap(1, 3);
        }
        if result[0] == result[1] {
            result.swap(1, 2);
        }
        result
    } else {
        styles.into_iter().take(words.len()).collect()
    };

    words.iter().enumerate().map(|(i, word)| {
        let style = available_styles[i];
        match style {
            0 => word.to_uppercase(),           // ALL CAPS
            1 => word.to_lowercase(),           // all lowercase
            _ => {                              // Capitalized
                let mut chars = word.chars();
                match chars.next() {
                    None => String::new(),
                    Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                }
            }
        }
    }).collect()
}

fn assemble_password(rng: &mut impl Rng, words: &[String]) -> String {
    let separators = ['!', '@', '#', '$', '%', '&', '*', '?', '+', '='];
    let mut result = String::new();

    for (i, word) in words.iter().enumerate() {
        // Add the word
        result.push_str(word);

        // Between words: always add separator, sometimes add number
        if i < words.len() - 1 {
            // Always add separator between words
            let sep = separators.choose(rng).unwrap();
            result.push(*sep);

            // Sometimes add a number after the separator
            if rng.gen_bool(0.5) {
                let num_len = rng.gen_range(1..=4);
                let num = match num_len {
                    1 => rng.gen_range(0..10).to_string(),
                    2 => rng.gen_range(10..100).to_string(),
                    3 => rng.gen_range(100..1000).to_string(),
                    _ => rng.gen_range(1000..10000).to_string(),
                };
                result.push_str(&num);
            }
        }
    }

    // Ensure we have at least one number - add at end if needed
    if !result.chars().any(|c| c.is_ascii_digit()) {
        let num_len = rng.gen_range(1..=4);
        let num = match num_len {
            1 => rng.gen_range(0..10).to_string(),
            2 => rng.gen_range(10..100).to_string(),
            3 => rng.gen_range(100..1000).to_string(),
            _ => rng.gen_range(1000..10000).to_string(),
        };
        result.push_str(&num);
    }

    result
}

fn calculate_entropy(password: &str, word_count: usize) -> f64 {
    // Base entropy from word selection (EFF wordlist has 7776 words)
    let word_entropy = (7776_f64).log2() * word_count as f64;

    // Character set entropy
    let mut charset_size = 0;
    if password.chars().any(|c| c.is_lowercase()) { charset_size += 26; }
    if password.chars().any(|c| c.is_uppercase()) { charset_size += 26; }
    if password.chars().any(|c| c.is_ascii_digit()) { charset_size += 10; }
    if password.chars().any(|c| !c.is_alphanumeric()) { charset_size += 32; }

    let char_entropy = (charset_size as f64).log2() * password.len() as f64;

    // Conservative estimate: use the higher of the two, but not their sum
    // (to avoid overestimating entropy from transformations)
    word_entropy.max(char_entropy * 0.7)
}
