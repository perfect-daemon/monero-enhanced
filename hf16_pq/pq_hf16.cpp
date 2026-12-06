#include <cstring>
#include <sodium.h>
#include <secp256k1.h>
#include "../notation_cpp/xmr_notation.cpp"
#include "pq_hf16.hpp"

namespace PQHF16
{

static bool legacy_owner_commitment_equal(
  const LegacyOwnersCommitment& a,
  const LegacyOwnersCommitment& b
)
{
  return std::memcmp(a.bytes.data(), b.bytes.data(), 32) == 0;
}

bool legacy_key_image_equal(
  const LegacyKeyImage& a,
  const LegacyKeyImage& b
)
{
  return std::memcmp(a.bytes.data(), b.bytes.data(), 32) == 0;
}

static bool legacy_amount_commitment_equal(
  const LegacyAmountCommitment& a,
  const LegacyAmountCommitment& b
)
{
  return std::memcmp(a.bytes.data(), b.bytes.data(), 32) == 0;
}

static bool legacy_scalar_equal(
  const LegacyScalar& a,
  const LegacyScalar& b
)
{
  return std::memcmp(a.bytes.data(), b.bytes.data(), 32) == 0;
}

// the number 32 bytes are, mod the group order
static Ed25519::Number number_of(
  const std::array<std::uint8_t, 32>& bytes
)
{
  Bytes64 wide = {};
  std::memcpy(wide.data(), bytes.data(), 32);
  return Ed25519::Number::of_64_bytes(wide);
}

static LegacyOwnersCommitment legacy_owner_commitment(
  const LegacyScalar& x
)
{
  LegacyOwnersCommitment result = {};
  result.bytes = (number_of(x.bytes) * Bases::G()).to_bytes();
  return result;
}

static LegacyKeyImage legacy_key_image(
  const LegacyScalar& x,
  const LegacyOwnersCommitment& owner_commitment
)
{
  Bytes owner_bytes(32);
  std::memcpy(owner_bytes.data(), owner_commitment.bytes.data(), 32);
  LegacyKeyImage result = {};
  result.bytes = (number_of(x.bytes) * Ed25519::Hp_old(owner_bytes)).to_bytes();
  return result;
}

static LegacyAmountCommitment legacy_amount_commitment(
  const LegacyScalar& z,
  std::uint64_t a
)
{
  LegacyAmountCommitment result = {};
  result.bytes = (number_of(z.bytes) * Bases::G() + Ed25519::Number::of(a) * Bases::H()).to_bytes();
  return result;
}

static LegacyScalar wallet2_output_secret_key(
  const LegacyScalar& k,
  const LegacyScalar& s
)
{
  LegacyScalar result = {};
  result.bytes = (number_of(k.bytes) + number_of(s.bytes)).to_bytes();
  return result;
}

static LegacyScalar wallet2_subaddress_scalar(
  const LegacyScalar& sk_view,
  std::uint32_t major,
  std::uint32_t minor
)
{
  Bytes input(8 + 32 + 4 + 4);
  std::memcpy(input.data(), "SubAddr\0", 8);
  std::memcpy(input.data() + 8, sk_view.bytes.data(), 32);
  std::memcpy(input.data() + 40, &major, 4);
  std::memcpy(input.data() + 44, &minor, 4);
  LegacyScalar result = {};
  result.bytes = Ed25519::Hs(input).to_bytes();
  return result;
}

static LegacyScalar wallet2_address_secret(
  const LegacyScalar& sk_spend,
  const LegacyScalar& m
)
{
  LegacyScalar result = {};
  result.bytes = (number_of(sk_spend.bytes) + number_of(m.bytes)).to_bytes();
  return result;
}

static std::array<std::uint8_t, 32> pbkdf2_hmac_sha256(
  const std::uint8_t* password,
  std::size_t password_size,
  const std::uint8_t* salt,
  std::size_t salt_size,
  std::uint64_t rounds
)
{
  const std::uint8_t block_index[4] = {0, 0, 0, 1};
  std::array<std::uint8_t, 32> u = {};
  crypto_auth_hmacsha256_state state;
  crypto_auth_hmacsha256_init(&state, password, password_size);
  crypto_auth_hmacsha256_update(&state, salt, salt_size);
  crypto_auth_hmacsha256_update(&state, block_index, 4);
  crypto_auth_hmacsha256_final(&state, u.data());
  std::array<std::uint8_t, 32> result = u;
  for (std::uint64_t round = 1; round < rounds; ++round)
  {
    crypto_auth_hmacsha256_init(&state, password, password_size);
    crypto_auth_hmacsha256_update(&state, u.data(), 32);
    crypto_auth_hmacsha256_final(&state, u.data());
    for (std::size_t i = 0; i < 32; ++i)
    {
      result[i] ^= u[i];
    }
  }
  return result;
}

// the equations

bool equation_1_membership(
  const LegacyState& legacy_state,
  std::uint64_t j,
  LegacyOwnedOutput& L
)
{
  if (j >= legacy_state.outputs.size())
  {
    return false;
  }
  L = legacy_state.outputs[j];
  return true;
}

bool equation_2_ownership(
  const LegacyOwnersCommitment& owner_commitment,
  const LegacyScalar& x
)
{
  return legacy_owner_commitment_equal(owner_commitment, legacy_owner_commitment(x));
}

bool equation_3_key_image(
  const LegacyKeyImage& I,
  const LegacyScalar& x,
  const LegacyOwnersCommitment& owner_commitment
)
{
  return legacy_key_image_equal(I, legacy_key_image(x, owner_commitment));
}

bool equation_4a_amount_open(
  std::uint64_t a,
  std::uint64_t open_amount
)
{
  return a == open_amount;
}

bool equation_4b_amount_hidden(
  const LegacyAmountCommitment& amount_commitment,
  const LegacyScalar& z,
  std::uint64_t a
)
{
  return legacy_amount_commitment_equal(amount_commitment, legacy_amount_commitment(z, a));
}

void equation_5a_1_tx_key(
  const LegacyTxKey& tx_key,
  LegacyTxKey& R
)
{
  R = tx_key;
}

bool equation_5a_2_key_derivation(
  const LegacyScalar& sk_view,
  const LegacyTxKey& R,
  LegacyKeyDerivation& D
)
{
  Ed25519::Point R_point;
  if (!Ed25519::Point::from_bytes(R.bytes, R_point))
  {
    return false;
  }
  D.bytes = (number_of(sk_view.bytes) * R_point).times(8).to_bytes();
  return true;
}

void equation_5a_3_shared_scalar(
  const LegacyKeyDerivation& D,
  std::uint64_t index,
  LegacyScalar& k
)
{
  Bytes input(32);
  std::memcpy(input.data(), D.bytes.data(), 32);
  while (index >= 0x80)
  {
    input.push_back(static_cast<std::uint8_t>(index & 0x7f) | 0x80);
    index >>= 7;
  }
  input.push_back(static_cast<std::uint8_t>(index));
  k.bytes = Ed25519::Hs(input).to_bytes();
}

void equation_5b_1_tx_aux_key(
  const LegacyTxKey& tx_aux_key,
  LegacyTxKey& R
)
{
  R = tx_aux_key;
}

bool equation_5b_2_key_derivation(
  const LegacyScalar& sk_view,
  const LegacyTxKey& R,
  LegacyKeyDerivation& D
)
{
  Ed25519::Point R_point;
  if (!Ed25519::Point::from_bytes(R.bytes, R_point))
  {
    return false;
  }
  D.bytes = (number_of(sk_view.bytes) * R_point).times(8).to_bytes();
  return true;
}

void equation_5b_3_shared_scalar(
  const LegacyKeyDerivation& D,
  std::uint64_t index,
  LegacyScalar& k
)
{
  Bytes input(32);
  std::memcpy(input.data(), D.bytes.data(), 32);
  while (index >= 0x80)
  {
    input.push_back(static_cast<std::uint8_t>(index & 0x7f) | 0x80);
    index >>= 7;
  }
  input.push_back(static_cast<std::uint8_t>(index));
  k.bytes = Ed25519::Hs(input).to_bytes();
}

bool equation_6_output_secret_key(
  const LegacyScalar& x,
  const LegacyScalar& k,
  const LegacyScalar& s
)
{
  return legacy_scalar_equal(x, wallet2_output_secret_key(k, s));
}

bool equation_7a_1_amount(
  std::uint64_t a,
  const LegacyEncryptedAmount& encrypted_amount,
  const LegacyScalar& k
)
{
  Bytes input(6 + 32);
  std::memcpy(input.data(), "amount", 6);
  std::memcpy(input.data() + 6, k.bytes.data(), 32);
  const Bytes32 pad = Keccak::hash(input);
  std::uint64_t pad_number = 0;
  std::uint64_t encrypted_number = 0;
  std::memcpy(&pad_number, pad.data(), 8);
  std::memcpy(&encrypted_number, encrypted_amount.bytes.data(), 8);
  return a == (encrypted_number ^ pad_number);
}

bool equation_7a_2_mask(
  const LegacyScalar& z,
  const LegacyScalar& k
)
{
  Bytes input(15 + 32);
  std::memcpy(input.data(), "commitment_mask", 15);
  std::memcpy(input.data() + 15, k.bytes.data(), 32);
  LegacyScalar mask = {};
  mask.bytes = Ed25519::Hs(input).to_bytes();
  return legacy_scalar_equal(z, mask);
}

bool equation_7b_1_mask(
  const LegacyScalar& z,
  const LegacyEncryptedMaskLong& encrypted_mask_long,
  const LegacyScalar& k
)
{
  Bytes input(32);
  std::memcpy(input.data(), k.bytes.data(), 32);
  const Ed25519::Number first = Ed25519::Hs(input);
  LegacyScalar mask = {};
  mask.bytes = (number_of(encrypted_mask_long.bytes) - first).to_bytes();
  return legacy_scalar_equal(z, mask);
}

bool equation_7b_2_amount(
  std::uint64_t a,
  const LegacyEncryptedAmountLong& encrypted_amount_long,
  const LegacyScalar& k
)
{
  Bytes input(32);
  std::memcpy(input.data(), k.bytes.data(), 32);
  const Bytes32 first_bytes = Ed25519::Hs(input).to_bytes();
  std::memcpy(input.data(), first_bytes.data(), 32);
  const Ed25519::Number second = Ed25519::Hs(input);
  LegacyScalar amount = {};
  amount.bytes = (number_of(encrypted_amount_long.bytes) - second).to_bytes();
  LegacyScalar a_scalar = {};
  a_scalar.bytes = Ed25519::Number::of(a).to_bytes();
  return legacy_scalar_equal(a_scalar, amount);
}

bool equation_8a_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 32)
  {
    return false;
  }
  std::array<std::uint8_t, 32> bytes = {};
  std::memcpy(bytes.data(), seed_derived_bytes.bytes.data(), 32);
  LegacyScalar derived = {};
  derived.bytes = number_of(bytes).to_bytes();
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8a_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
)
{
  LegacyScalar derived = {};
  derived.bytes = number_of(Keccak::hash(sk_spend.bytes)).to_bytes();
  return legacy_scalar_equal(sk_view, derived);
}

bool equation_8b_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 32)
  {
    return false;
  }
  LegacyScalar derived = {};
  derived.bytes = number_of(Keccak::hash(seed_derived_bytes.bytes)).to_bytes();
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8b_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
)
{
  LegacyScalar derived = {};
  derived.bytes = number_of(Keccak::hash(sk_spend.bytes)).to_bytes();
  return legacy_scalar_equal(sk_view, derived);
}

bool equation_8c_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 16)
  {
    return false;
  }
  LegacyScalar derived = {};
  derived.bytes = number_of(Keccak::hash(seed_derived_bytes.bytes)).to_bytes();
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8c_2_view_key(
  const LegacyScalar& sk_view,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 16)
  {
    return false;
  }
  const Bytes32 first = Keccak::hash(seed_derived_bytes.bytes);
  LegacyScalar derived = {};
  derived.bytes = number_of(Keccak::hash(first)).to_bytes();
  return legacy_scalar_equal(sk_view, derived);
}

bool equation_8d_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 192)
  {
    return false;
  }
  std::array<std::uint8_t, 64> hash = {};
  crypto_hash_sha512(hash.data(), seed_derived_bytes.bytes.data(), 192);
  std::array<std::uint8_t, 32> first = {};
  std::memcpy(first.data(), hash.data(), 32);
  LegacyScalar derived = {};
  derived.bytes = number_of(first).to_bytes();
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8d_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
)
{
  LegacyScalar derived = {};
  derived.bytes = number_of(Keccak::hash(sk_spend.bytes)).to_bytes();
  return legacy_scalar_equal(sk_view, derived);
}

bool equation_8e_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 64)
  {
    return false;
  }
  const std::array<std::uint8_t, 32> key = pbkdf2_hmac_sha256(seed_derived_bytes.bytes.data(), 32, seed_derived_bytes.bytes.data() + 32, 32, 10000);
  LegacyScalar derived = {};
  derived.bytes = number_of(key).to_bytes();
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8e_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
)
{
  LegacyScalar derived = {};
  derived.bytes = number_of(Keccak::hash(sk_spend.bytes)).to_bytes();
  return legacy_scalar_equal(sk_view, derived);
}

bool equation_8f_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 32)
  {
    return false;
  }
  LegacyScalar derived = {};
  derived.bytes = number_of(Keccak::hash(seed_derived_bytes.bytes)).to_bytes();
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8f_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
)
{
  LegacyScalar derived = {};
  derived.bytes = number_of(Keccak::hash(sk_spend.bytes)).to_bytes();
  return legacy_scalar_equal(sk_view, derived);
}

bool equation_8g_1_spend_key(
  const LegacyScalar& sk_spend,
  const LegacySeedDerived& seed_derived_bytes
)
{
  if (seed_derived_bytes.bytes.size() != 64)
  {
    return false;
  }
  const std::uint8_t* k_par = seed_derived_bytes.bytes.data();
  const std::uint8_t* c_par = seed_derived_bytes.bytes.data() + 32;
  secp256k1_context* context = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
  secp256k1_pubkey parent_public = {};
  if (!secp256k1_ec_pubkey_create(context, &parent_public, k_par))
  {
    secp256k1_context_destroy(context);
    return false;
  }
  std::array<std::uint8_t, 37> message = {};
  std::size_t compressed_size = 33;
  secp256k1_ec_pubkey_serialize(context, message.data(), &compressed_size, &parent_public, SECP256K1_EC_COMPRESSED);
  std::array<std::uint8_t, 64> mac = {};
  crypto_auth_hmacsha512(mac.data(), message.data(), 37, c_par);
  std::array<std::uint8_t, 32> k = {};
  std::memcpy(k.data(), k_par, 32);
  if (!secp256k1_ec_seckey_tweak_add(context, k.data(), mac.data()))
  {
    secp256k1_context_destroy(context);
    return false;
  }
  secp256k1_context_destroy(context);
  LegacyScalar derived = {};
  derived.bytes = number_of(k).to_bytes();
  return legacy_scalar_equal(sk_spend, derived);
}

bool equation_8g_2_view_key(
  const LegacyScalar& sk_view,
  const LegacyScalar& sk_spend
)
{
  LegacyScalar derived = {};
  derived.bytes = number_of(Keccak::hash(sk_spend.bytes)).to_bytes();
  return legacy_scalar_equal(sk_view, derived);
}

void equation_9a_subaddress_scalar_main(
  LegacyScalar& m
)
{
  m = {};
}

void equation_9b_subaddress_scalar(
  const LegacyScalar& sk_view,
  std::uint32_t major,
  std::uint32_t minor,
  LegacyScalar& m
)
{
  m = wallet2_subaddress_scalar(sk_view, major, minor);
}

bool equation_10_address_secret(
  const LegacyScalar& s,
  const LegacyScalar& sk_spend,
  const LegacyScalar& m
)
{
  return legacy_scalar_equal(s, wallet2_address_secret(sk_spend, m));
}

}
