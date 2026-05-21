#!/usr/bin/env bash
set -euo pipefail

if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 3) )); then
  printf 'Error: pwgen.sh requires Bash 4.3 or newer\n' >&2
  exit 1
fi

SCRIPT_VERSION='1.0.0'
DEFAULT_SEPARATORS='!@#$%&*?+='
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"

fail() {
  printf 'Error: %s\n' "$1" >&2
  exit 1
}

usage() {
  cat <<'USAGE'
Usage: pwgen.sh [options]

Options:
  -c, --count <N>           Number of passwords to generate (default: 1)
  -l, --length <N>          Exact password length, minimum 8
      --min-length <N>      Minimum password length (default: 18)
      --max-length <N>      Maximum password length (default: 32)
  -w, --words <N>           Number of words to use, 2-6
      --separators <CHARS>  Separator characters (default: !@#$%&*?+=)
  -j, --json                Output JSON
  -m, --metadata            Show length, word count, and entropy
      --min-entropy <BITS>  Minimum entropy bits (default: 60.0)
      --wordlist <PATH>     Plain-text wordlist path (default: wordlist.txt)
      --version             Show version
  -h, --help                Show help
USAGE
}

parse_int() {
  local name="$1"
  local value="$2"
  [[ "$value" =~ ^[0-9]+$ ]] || fail "$name must be an integer"
  printf '%s\n' "$value"
}

parse_float() {
  local name="$1"
  local value="$2"
  [[ "$value" =~ ^([0-9]+([.][0-9]*)?|[.][0-9]+)([eE][+-]?[0-9]+)?$ ]] || fail "$name must be a number"
  printf '%s\n' "$value"
}

require_value() {
  local name="$1"
  local value="${2-}"
  [[ -n "${2+x}" ]] || fail "$name requires a value"
  printf '%s\n' "$value"
}

is_ascii() {
  local byte
  for byte in $(printf '%s' "$1" | od -An -v -tu1); do
    (( byte <= 127 )) || return 1
  done
  return 0
}

RAND_VALUES=()

fill_rand_pool() {
  RAND_VALUES=( $(od -An -N1024 -tu4 /dev/urandom) )
  (( ${#RAND_VALUES[@]} > 0 )) || fail 'could not read random bytes'
}

rand_uint32() {
  if (( ${#RAND_VALUES[@]} == 0 )); then
    fill_rand_pool
  fi

  local last=$(( ${#RAND_VALUES[@]} - 1 ))
  local value="${RAND_VALUES[$last]}"
  unset 'RAND_VALUES[$last]'
  printf '%s\n' "$value"
}

rand_int() {
  local max="$1"
  (( max > 0 )) || fail 'internal error: random bound must be positive'

  local range=4294967296
  local limit=$(( (range / max) * max ))
  local value

  while true; do
    value="$(rand_uint32)"
    if (( value < limit )); then
      printf '%s\n' "$(( value % max ))"
      return
    fi
  done
}

rand_range() {
  local min="$1"
  local max="$2"
  printf '%s\n' "$(( min + $(rand_int "$(( max - min + 1 ))") ))"
}

shuffle_copy() {
  local src_name="$1"
  local dest_name="$2"
  local -n src="$src_name"
  local -n dest="$dest_name"
  local i j tmp

  dest=("${src[@]}")
  for (( i=${#dest[@]} - 1; i > 0; i-- )); do
    j="$(rand_int "$(( i + 1 ))")"
    tmp="${dest[$i]}"
    dest[$i]="${dest[$j]}"
    dest[$j]="$tmp"
  done
}

choose_from() {
  local array_name="$1"
  local -n choices="$array_name"
  local idx
  (( ${#choices[@]} > 0 )) || fail 'internal error: cannot choose from an empty set'
  idx="$(rand_int "${#choices[@]}")"
  printf '%s\n' "${choices[$idx]}"
}

word_from_bucket() {
  local len="$1"
  local idx="$2"
  local bucket_name="WORDS_LEN_$len"
  local -n bucket="$bucket_name"
  printf '%s\n' "${bucket[$idx]}"
}

append_word_to_bucket() {
  local len="$1"
  local word="$2"
  local bucket_name="WORDS_LEN_$len"
  declare -g -a "$bucket_name"
  local -n bucket="$bucket_name"
  bucket+=("$word")
}

choose_word_by_length_range() {
  local min_len="$1"
  local max_len="$2"
  local total=0
  local len count offset

  for (( len = min_len; len <= max_len; len++ )); do
    count="${LENGTH_COUNTS[$len]:-0}"
    total=$(( total + count ))
  done

  (( total > 0 )) || return 1

  offset="$(rand_int "$total")"
  for (( len = min_len; len <= max_len; len++ )); do
    count="${LENGTH_COUNTS[$len]:-0}"
    if (( offset < count )); then
      word_from_bucket "$len" "$offset"
      return 0
    fi
    offset=$(( offset - count ))
  done

  return 1
}

log2() {
  awk -v value="$1" 'BEGIN { printf "%.12f\n", log(value) / log(2) }'
}

float_ge() {
  awk -v left="$1" -v right="$2" 'BEGIN { exit !(left + 0 >= right + 0) }'
}

min_word_count_for_entropy() {
  local n word_bits sep_bits padding_bits style_bits estimate

  if (( MIN_ENTROPY_SCALED <= 0 )); then
    printf '2\n'
    return
  fi

  for (( n = 2; n <= 6; n++ )); do
    word_bits=$(( 9000 * n ))
    if (( ${#SEP_CHARS[@]} > 1 )); then
      sep_bits=$(( LOG2_SEP_SCALED * (n - 1) ))
      padding_bits=$(( LOG2_10_SCALED + LOG2_SEP_SCALED ))
    else
      sep_bits=0
      padding_bits="$LOG2_10_SCALED"
    fi

    case "$n" in
      2|3) style_bits=2600 ;;
      4) style_bits=4200 ;;
      5) style_bits=5200 ;;
      *) style_bits=5800 ;;
    esac

    estimate=$(( word_bits + sep_bits + padding_bits + style_bits ))
    if (( estimate >= MIN_ENTROPY_SCALED )); then
      printf '%s\n' "$n"
      return
    fi
  done

  printf '6\n'
}

base_password_length() {
  local total=0
  local word
  for word in "$@"; do
    total=$(( total + ${#word} ))
  done
  if (( $# > 0 )); then
    total=$(( total + $# - 1 ))
  fi
  printf '%s\n' "$total"
}

select_words_for_length() {
  local word_count="$1"
  local target_length="$2"
  local separator_chars=$(( word_count - 1 ))
  local min_padding=1
  local char_budget_max=$(( target_length - separator_chars - min_padding ))
  local char_budget_min=$(( word_count * 3 ))
  local try words total_length word idx i

  (( char_budget_max < 0 )) && char_budget_max=0

  for (( try = 0; try < 10; try++ )); do
    words=()
    declare -A used=()
    while (( ${#words[@]} < word_count )); do
      idx="$(rand_int "${#ALLOWED_WORDS[@]}")"
      if [[ -z "${used[$idx]+x}" ]]; then
        used[$idx]=1
        words+=("${ALLOWED_WORDS[$idx]}")
      fi
    done

    total_length=0
    for word in "${words[@]}"; do
      total_length=$(( total_length + ${#word} ))
    done
    if (( total_length >= char_budget_min && total_length <= char_budget_max )); then
      SELECTED_WORDS=("${words[@]}")
      return
    fi
  done

  SELECTED_WORDS=()
  local remaining_budget_max="$char_budget_max"
  local remaining_budget_min="$char_budget_min"
  local words_left min_for_others max_for_others word_min_len word_max_len
  local candidates=()
  declare -A used_words=()

  for (( i = 0; i < word_count; i++ )); do
    words_left=$(( word_count - i ))
    min_for_others=$(( (words_left - 1) * 3 ))
    max_for_others=$(( (words_left - 1) * 12 ))
    word_min_len=$(( remaining_budget_min - max_for_others ))
    (( word_min_len < 3 )) && word_min_len=3
    word_max_len=$(( remaining_budget_max - min_for_others ))
    (( word_max_len > 15 )) && word_max_len=15
    (( word_max_len < 0 )) && word_max_len=0

    local found=0
    local pick_tries
    for (( pick_tries = 0; pick_tries < 20; pick_tries++ )); do
      if word="$(choose_word_by_length_range "$word_min_len" "$word_max_len")"; then
        if [[ -z "${used_words[$word]+x}" ]]; then
          found=1
          break
        fi
      else
        break
      fi
    done
    if (( ! found )); then
      word="$(choose_from ALLOWED_WORDS)"
    fi

    used_words["$word"]=1
    remaining_budget_max=$(( remaining_budget_max - ${#word} ))
    remaining_budget_min=$(( remaining_budget_min - ${#word} ))
    (( remaining_budget_max < 0 )) && remaining_budget_max=0
    (( remaining_budget_min < 0 )) && remaining_budget_min=0
    SELECTED_WORDS+=("$word")
  done
}

effective_pool() {
  if (( ${#SELECTED_WORDS[@]} == 0 )); then
    printf '%s\n' "${#ALLOWED_WORDS[@]}"
    return
  fi

  local log_sum=0.0
  local word len candidates
  for word in "${SELECTED_WORDS[@]}"; do
    len="${#word}"
    candidates="${LENGTH_COUNTS[$len]:-1}"
    log_sum="$(awk -v sum="$log_sum" -v count="$candidates" '
      BEGIN {
        if (count < 1) {
          count = 1
        }
        printf "%.12f\n", sum + log(count) / log(2)
      }
    ')"
  done

  awk -v sum="$log_sum" -v count="${#SELECTED_WORDS[@]}" '
    BEGIN {
      pool = exp(log(2) * (sum / count))
      if (pool < 1) {
        pool = 1
      }
      printf "%d\n", int(pool)
    }
  '
}

has_adjacent_duplicate() {
  local array_name="$1"
  local -n styles="$array_name"
  local i
  for (( i = 0; i < ${#styles[@]} - 1; i++ )); do
    [[ "${styles[$i]}" == "${styles[$(( i + 1 ))]}" ]] && return 0
  done
  return 1
}

transform_words() {
  local styles=(0 1 2)
  local shuffled_styles=()
  local assigned=()
  local repeat_style try i style word first rest

  shuffle_copy styles shuffled_styles

  if (( ${#SELECTED_WORDS[@]} >= 4 )); then
    repeat_style="$(choose_from shuffled_styles)"
    assigned=("${shuffled_styles[@]}")
    for (( i = 3; i < ${#SELECTED_WORDS[@]}; i++ )); do
      assigned+=("$repeat_style")
    done
    shuffle_copy assigned assigned
    for (( try = 0; try < 20; try++ )); do
      if ! has_adjacent_duplicate assigned; then
        break
      fi
      shuffle_copy assigned assigned
    done
  else
    for (( i = 0; i < ${#SELECTED_WORDS[@]}; i++ )); do
      assigned+=("${shuffled_styles[$i]}")
    done
  fi

  TRANSFORMED_WORDS=()
  for (( i = 0; i < ${#SELECTED_WORDS[@]}; i++ )); do
    word="${SELECTED_WORDS[$i]}"
    style="${assigned[$i]}"
    case "$style" in
      0) TRANSFORMED_WORDS+=("${word^^}") ;;
      1) TRANSFORMED_WORDS+=("${word,,}") ;;
      *)
        first="${word:0:1}"
        rest="${word:1}"
        TRANSFORMED_WORDS+=("${first^^}${rest}")
        ;;
    esac
  done
}

random_digit() {
  rand_int 10
}

random_padding_chars() {
  local count="$1"
  local shuffled=()
  PADDING_CHARS=()

  (( count == 0 )) && return

  PADDING_CHARS+=("$(random_digit)")
  if (( count >= 2 )); then
    PADDING_CHARS+=("$(choose_from SEP_CHARS)")
  fi

  while (( ${#PADDING_CHARS[@]} < count )); do
    if (( $(rand_int 100) < 15 )); then
      PADDING_CHARS+=("$(choose_from SEP_CHARS)")
    else
      PADDING_CHARS+=("$(random_digit)")
    fi
  done

  shuffle_copy PADDING_CHARS shuffled
  PADDING_CHARS=("${shuffled[@]}")
}

distribute_padding() {
  local slot_count="$1"
  local padding_copy=("${PADDING_CHARS[@]}")
  local slot_indexes=()
  local slot_order=()
  local guaranteed_slots slot last i ch

  SLOTS=()
  for (( i = 0; i < slot_count; i++ )); do
    SLOTS+=('')
    slot_indexes+=("$i")
  done

  (( slot_count == 0 )) && return

  shuffle_copy slot_indexes slot_order
  guaranteed_slots="$slot_count"
  (( guaranteed_slots > ${#padding_copy[@]} )) && guaranteed_slots="${#padding_copy[@]}"

  for (( i = 0; i < guaranteed_slots; i++ )); do
    slot="${slot_order[$i]}"
    last=$(( ${#padding_copy[@]} - 1 ))
    SLOTS[$slot]+="${padding_copy[$last]}"
    unset 'padding_copy[$last]'
    padding_copy=("${padding_copy[@]}")
  done

  for ch in "${padding_copy[@]}"; do
    slot="$(rand_int "$slot_count")"
    SLOTS[$slot]+="$ch"
  done
}

assemble_password() {
  local target_length="$1"
  local base_length padding_count result i

  base_length="$(base_password_length "${TRANSFORMED_WORDS[@]}")"
  if (( target_length > base_length )); then
    padding_count=$(( target_length - base_length ))
  else
    padding_count=0
  fi

  random_padding_chars "$padding_count"
  distribute_padding "$(( ${#TRANSFORMED_WORDS[@]} + 1 ))"

  result="${SLOTS[0]}"
  for (( i = 0; i < ${#TRANSFORMED_WORDS[@]}; i++ )); do
    result+="${TRANSFORMED_WORDS[$i]}"
    if (( i < ${#TRANSFORMED_WORDS[@]} - 1 )); then
      result+="$(choose_from SEP_CHARS)"
      result+="${SLOTS[$(( i + 1 ))]}"
    fi
  done
  result+="${SLOTS[${#TRANSFORMED_WORDS[@]}]}"

  PASSWORD="$result"
}

calculate_entropy() {
  local word_count="$1"
  local padding_count="$2"
  local pool="$3"

  awk -v word_count="$word_count" \
      -v separator_count="${#SEP_CHARS[@]}" \
      -v padding_count="$padding_count" \
      -v pool="$pool" '
    function log2(value) { return log(value) / log(2) }
    BEGIN {
      word_entropy = log2(pool) * word_count
      separator_entropy = separator_count > 1 ? log2(separator_count) * (word_count - 1) : 0.0

      if (padding_count == 0) {
        padding_entropy = 0.0
      } else if (padding_count == 1) {
        padding_entropy = log2(10.0)
      } else {
        padding_entropy = log2(10.0) + log2(separator_count) + (padding_count - 2) * log2(10.0)
      }

      if (word_count == 2 || word_count == 3) {
        style_arrangements = 6.0
      } else if (word_count == 4) {
        style_arrangements = 18.0
      } else if (word_count == 5) {
        style_arrangements = 36.0
      } else if (word_count == 6) {
        style_arrangements = 54.0
      } else {
        style_arrangements = 6.0
      }

      printf "%.12f\n", word_entropy + separator_entropy + padding_entropy + log2(style_arrangements)
    }
  '
}

scaled_log2() {
  awk -v value="$1" 'BEGIN { printf "%d\n", int((log(value) / log(2)) * 1000) }'
}

calculate_entropy_scaled() {
  local word_count="$1"
  local padding_count="$2"
  local word_entropy=0
  local separator_entropy=0
  local padding_entropy=0
  local style_entropy
  local word len

  for word in "${SELECTED_WORDS[@]}"; do
    len="${#word}"
    word_entropy=$(( word_entropy + ${LOG2_LENGTH_SCALED[$len]:-0} ))
  done

  if (( ${#SEP_CHARS[@]} > 1 )); then
    separator_entropy=$(( LOG2_SEP_SCALED * (word_count - 1) ))
  fi

  if (( padding_count == 1 )); then
    padding_entropy="$LOG2_10_SCALED"
  elif (( padding_count >= 2 )); then
    padding_entropy=$(( LOG2_10_SCALED + LOG2_SEP_SCALED + LOG2_10_SCALED * (padding_count - 2) ))
  fi

  case "$word_count" in
    2|3) style_entropy=2584 ;;
    4) style_entropy=4169 ;;
    5) style_entropy=5169 ;;
    6) style_entropy=5754 ;;
    *) style_entropy=2584 ;;
  esac

  printf '%s\n' "$(( word_entropy + separator_entropy + padding_entropy + style_entropy ))"
}

format_entropy_json() {
  local scaled="$1"
  printf '%d.%03d' "$(( scaled / 1000 ))" "$(( scaled % 1000 ))"
}

format_entropy_metadata() {
  local scaled="$1"
  local tenths=$(( (scaled + 50) / 100 ))
  printf '%d.%d' "$(( tenths / 10 ))" "$(( tenths % 10 ))"
}

new_password() {
  local target_length min_words max_by_length max_words word_count base_length padding_count

  if (( MIN_LENGTH == MAX_LENGTH )); then
    target_length="$MIN_LENGTH"
  else
    target_length="$(rand_range "$MIN_LENGTH" "$MAX_LENGTH")"
  fi

  if [[ -n "$WORDS_OPTION" ]]; then
    min_words="$WORDS_OPTION"
  else
    min_words="$(min_word_count_for_entropy)"
  fi

  max_by_length=$(( target_length / 4 ))
  (( max_by_length < 2 )) && max_by_length=2
  (( max_by_length > 6 )) && max_by_length=6

  if [[ -n "$WORDS_OPTION" ]]; then
    max_words="$WORDS_OPTION"
  else
    max_words="$max_by_length"
  fi

  if (( min_words >= max_words )); then
    word_count="$max_words"
  else
    word_count="$(rand_range "$min_words" "$max_words")"
  fi

  select_words_for_length "$word_count" "$target_length"
  transform_words

  base_length="$(base_password_length "${TRANSFORMED_WORDS[@]}")"
  if (( target_length > base_length )); then
    padding_count=$(( target_length - base_length ))
  else
    padding_count=0
  fi

  assemble_password "$target_length"
  PASSWORD_LENGTH="${#PASSWORD}"
  PASSWORD_WORD_COUNT="$word_count"
  PASSWORD_ENTROPY_SCALED="$(calculate_entropy_scaled "$word_count" "$padding_count")"
}

json_escape() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  value="${value//$'\b'/\\b}"
  value="${value//$'\f'/\\f}"
  value="${value//$'\n'/\\n}"
  value="${value//$'\r'/\\r}"
  value="${value//$'\t'/\\t}"
  printf '%s' "$value"
}

COUNT=1
LENGTH=''
LENGTH_SET=0
MIN_LENGTH=18
MAX_LENGTH=32
MIN_LENGTH_SET=0
MAX_LENGTH_SET=0
WORDS_OPTION=''
SEPARATORS="$DEFAULT_SEPARATORS"
JSON_OUTPUT=0
METADATA_OUTPUT=0
MIN_ENTROPY=60.0
WORDLIST_PATH="$SCRIPT_DIR/wordlist.txt"

while (( $# > 0 )); do
  arg="$1"
  case "$arg" in
    -h|--help|-help)
      usage
      exit 0
      ;;
    --version|-version)
      printf 'pwgen.sh %s\n' "$SCRIPT_VERSION"
      exit 0
      ;;
    --count=*|-count=*)
      COUNT="$(parse_int '--count' "${arg#*=}")"
      ;;
    -c=* )
      COUNT="$(parse_int '--count' "${arg#*=}")"
      ;;
    -c|--count|-count)
      shift
      COUNT="$(parse_int '--count' "$(require_value '--count' "${1-}")")"
      ;;
    --length=*|-length=*)
      LENGTH="$(parse_int '--length' "${arg#*=}")"
      LENGTH_SET=1
      ;;
    -l=* )
      LENGTH="$(parse_int '--length' "${arg#*=}")"
      LENGTH_SET=1
      ;;
    -l|--length|-length)
      shift
      LENGTH="$(parse_int '--length' "$(require_value '--length' "${1-}")")"
      LENGTH_SET=1
      ;;
    --min-length=*|-min-length=*|-minlength=*)
      MIN_LENGTH="$(parse_int '--min-length' "${arg#*=}")"
      MIN_LENGTH_SET=1
      ;;
    --min-length|-min-length|-minlength)
      shift
      MIN_LENGTH="$(parse_int '--min-length' "$(require_value '--min-length' "${1-}")")"
      MIN_LENGTH_SET=1
      ;;
    --max-length=*|-max-length=*|-maxlength=*)
      MAX_LENGTH="$(parse_int '--max-length' "${arg#*=}")"
      MAX_LENGTH_SET=1
      ;;
    --max-length|-max-length|-maxlength)
      shift
      MAX_LENGTH="$(parse_int '--max-length' "$(require_value '--max-length' "${1-}")")"
      MAX_LENGTH_SET=1
      ;;
    --words=*|-words=*)
      WORDS_OPTION="$(parse_int '--words' "${arg#*=}")"
      ;;
    -w=* )
      WORDS_OPTION="$(parse_int '--words' "${arg#*=}")"
      ;;
    -w|--words|-words)
      shift
      WORDS_OPTION="$(parse_int '--words' "$(require_value '--words' "${1-}")")"
      ;;
    --separators=*|-separators=*)
      SEPARATORS="${arg#*=}"
      ;;
    --separators|-separators)
      shift
      SEPARATORS="$(require_value '--separators' "${1-}")"
      ;;
    -j|--json|-json)
      JSON_OUTPUT=1
      ;;
    -m|--metadata|-metadata)
      METADATA_OUTPUT=1
      ;;
    --min-entropy=*|-min-entropy=*|-minentropy=*)
      MIN_ENTROPY="$(parse_float '--min-entropy' "${arg#*=}")"
      ;;
    --min-entropy|-min-entropy|-minentropy)
      shift
      MIN_ENTROPY="$(parse_float '--min-entropy' "$(require_value '--min-entropy' "${1-}")")"
      ;;
    --wordlist=*|-wordlist=*)
      WORDLIST_PATH="${arg#*=}"
      ;;
    --wordlist|-wordlist)
      shift
      WORDLIST_PATH="$(require_value '--wordlist' "${1-}")"
      ;;
    *)
      fail "unknown option '$arg'"
      ;;
  esac
  shift
done

if (( LENGTH_SET )); then
  (( LENGTH >= 8 )) || fail '--length must be at least 8'
  if (( MIN_LENGTH_SET || MAX_LENGTH_SET )); then
    fail '--length cannot be combined with --min-length or --max-length'
  fi
fi

if (( ! LENGTH_SET && MIN_LENGTH > MAX_LENGTH )); then
  fail "--min-length ($MIN_LENGTH) cannot exceed --max-length ($MAX_LENGTH)"
fi

(( COUNT <= 10000 )) || fail '--count cannot exceed 10000'

float_ge "$MIN_ENTROPY" 0.0 || fail '--min-entropy must be a finite non-negative number'
LOG2_10_SCALED=3321
MIN_ENTROPY_SCALED="$(awk -v value="$MIN_ENTROPY" 'BEGIN { scaled = value * 1000; whole = int(scaled); if (scaled > whole) { whole++ } printf "%d\n", whole }')"

if [[ -n "$WORDS_OPTION" ]]; then
  (( WORDS_OPTION >= 2 && WORDS_OPTION <= 6 )) || fail '--words must be between 2 and 6'
fi

[[ -n "$SEPARATORS" ]] || fail '--separators must not be empty'
is_ascii "$SEPARATORS" || fail '--separators must contain only ASCII characters'
[[ -f "$WORDLIST_PATH" ]] || fail "wordlist not found: $WORDLIST_PATH"

SEP_CHARS=()
for (( i = 0; i < ${#SEPARATORS}; i++ )); do
  ch="${SEPARATORS:i:1}"
  seen=0
  for existing in "${SEP_CHARS[@]}"; do
    if [[ "$existing" == "$ch" ]]; then
      seen=1
      break
    fi
  done
  (( seen == 0 )) && SEP_CHARS+=("$ch")
done
LOG2_SEP_SCALED="$(scaled_log2 "${#SEP_CHARS[@]}")"

declare -A BLOCKED=()
for word in analog adi analogdevices devices autism rape nazi fuck shit damn hell ass dick cock pussy tit \
            bitch bastard retard cunt fag suicide kill death murder slave nigger spic chink; do
  BLOCKED["$word"]=1
done

declare -a ALLOWED_WORDS=()
declare -A LENGTH_COUNTS=()
while IFS= read -r word || [[ -n "$word" ]]; do
  word="${word%$'\r'}"
  [[ -n "$word" ]] || continue
  lower="${word,,}"
  if [[ -z "${BLOCKED[$lower]+x}" ]]; then
    ALLOWED_WORDS+=("$word")
    len="${#word}"
    LENGTH_COUNTS[$len]=$(( ${LENGTH_COUNTS[$len]:-0} + 1 ))
    append_word_to_bucket "$len" "$word"
  fi
done < "$WORDLIST_PATH"

(( ${#ALLOWED_WORDS[@]} > 0 )) || fail 'wordlist has no allowed words'

required_words=6
[[ -n "$WORDS_OPTION" ]] && required_words="$WORDS_OPTION"
(( ${#ALLOWED_WORDS[@]} >= required_words )) || fail "wordlist must have at least $required_words unique words"

declare -A LOG2_LENGTH_SCALED=()
for len in "${!LENGTH_COUNTS[@]}"; do
  LOG2_LENGTH_SCALED[$len]="$(scaled_log2 "${LENGTH_COUNTS[$len]}")"
done

if (( LENGTH_SET )); then
  MIN_LENGTH="$LENGTH"
  MAX_LENGTH="$LENGTH"
fi

PASSWORDS=()
ENTROPIES=()
LENGTHS=()
WORD_COUNTS=()

for (( i = 0; i < COUNT; i++ )); do
  generated=0
  for (( attempt = 0; attempt < 100; attempt++ )); do
    new_password
    if (( PASSWORD_ENTROPY_SCALED >= MIN_ENTROPY_SCALED && PASSWORD_LENGTH >= MIN_LENGTH && PASSWORD_LENGTH <= MAX_LENGTH )); then
      PASSWORDS+=("$PASSWORD")
      ENTROPIES+=("$PASSWORD_ENTROPY_SCALED")
      LENGTHS+=("$PASSWORD_LENGTH")
      WORD_COUNTS+=("$PASSWORD_WORD_COUNT")
      generated=1
      break
    fi
  done

  (( generated == 1 )) || fail 'Could not generate password meeting constraints after 100 attempts'
done

if (( JSON_OUTPUT )); then
  printf '[\n'
  for (( i = 0; i < ${#PASSWORDS[@]}; i++ )); do
    printf '  {\n'
    printf '    "password": "%s",\n' "$(json_escape "${PASSWORDS[$i]}")"
    printf '    "entropy_bits": %s,\n' "$(format_entropy_json "${ENTROPIES[$i]}")"
    printf '    "length": %s,\n' "${LENGTHS[$i]}"
    printf '    "word_count": %s\n' "${WORD_COUNTS[$i]}"
    if (( i == ${#PASSWORDS[@]} - 1 )); then
      printf '  }\n'
    else
      printf '  },\n'
    fi
  done
  printf ']\n'
elif (( METADATA_OUTPUT )); then
  for (( i = 0; i < ${#PASSWORDS[@]}; i++ )); do
    printf '%s (length: %s, words: %s, entropy: %s bits)\n' \
      "${PASSWORDS[$i]}" "${LENGTHS[$i]}" "${WORD_COUNTS[$i]}" "$(format_entropy_metadata "${ENTROPIES[$i]}")"
  done
else
  for password in "${PASSWORDS[@]}"; do
    printf '%s\n' "$password"
  done
fi
