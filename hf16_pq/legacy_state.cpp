#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <span>
#include <vector>

#include <lmdb.h>

#include "pq_hf16.hpp"

struct Reader
{
  std::span<const std::uint8_t> bytes;
  std::size_t position;
  bool failed;
};

static std::uint8_t read_byte(Reader& reader)
{
  if (reader.failed || reader.position == reader.bytes.size())
  {
    reader.failed = true;
    return 0;
  }
  reader.position += 1;
  return reader.bytes[reader.position - 1];
}

static std::uint64_t read_varint(Reader& reader)
{
  std::uint64_t value = 0;
  for (int shift = 0; shift < 64; shift += 7)
  {
    const std::uint8_t byte = read_byte(reader);
    value |= static_cast<std::uint64_t>(byte & 0x7f) << shift;
    if ((byte & 0x80) == 0)
    {
      return value;
    }
  }
  reader.failed = true;
  return 0;
}

static void read_into(Reader& reader, std::span<std::uint8_t> out)
{
  if (reader.failed || reader.bytes.size() - reader.position < out.size())
  {
    reader.failed = true;
    return;
  }
  std::memcpy(out.data(), reader.bytes.data() + reader.position, out.size());
  reader.position += out.size();
}

static void skip(Reader& reader, std::uint64_t count)
{
  if (reader.failed || reader.bytes.size() - reader.position < count)
  {
    reader.failed = true;
    return;
  }
  reader.position += count;
}

struct ExtraKeys
{
  std::array<std::uint8_t, 32> tx_key;
  bool tx_key_valid;
  std::vector<std::array<std::uint8_t, 32>> aux_keys;
};

static void read_extra(std::span<const std::uint8_t> extra, ExtraKeys& keys)
{
  bool aux_keys_seen = false;
  Reader reader = {extra, 0, false};
  while (reader.position < extra.size())
  {
    const std::uint8_t tag = read_byte(reader);
    if (tag == 0x01)
    {
      std::array<std::uint8_t, 32> key;
      read_into(reader, key);
      if (!reader.failed && !keys.tx_key_valid)
      {
        keys.tx_key = key;
        keys.tx_key_valid = true;
      }
    }
    else if (tag == 0x04)
    {
      const std::uint64_t count = read_varint(reader);
      if (count > (extra.size() - reader.position) / 32)
      {
        return;
      }
      std::vector<std::array<std::uint8_t, 32>> list(count);
      for (std::array<std::uint8_t, 32>& key : list)
      {
        read_into(reader, key);
      }
      if (!reader.failed && !aux_keys_seen)
      {
        keys.aux_keys = list;
        aux_keys_seen = true;
      }
    }
    else if (tag == 0x02 || tag == 0xde)
    {
      const std::uint64_t size = read_varint(reader);
      skip(reader, size);
      if (tag == 0x02 && size > 255)
      {
        return;
      }
    }
    else if (tag == 0x03)
    {
      const std::uint64_t size = read_varint(reader);
      const std::size_t start = reader.position;
      read_varint(reader);
      skip(reader, 32);
      if (reader.position - start != size)
      {
        return;
      }
    }
    else if (tag == 0x00)
    {
      const std::size_t rest = extra.size() - reader.position;
      for (std::size_t i = 0; i < rest; ++i)
      {
        if (read_byte(reader) != 0)
        {
          return;
        }
      }
      if (rest > 254)
      {
        return;
      }
    }
    else
    {
      return;
    }
    if (reader.failed)
    {
      return;
    }
  }
}

static bool read_transaction(std::span<const std::uint8_t> blob, std::vector<PQHF16::LegacyOwnedOutput>& outputs, std::vector<PQHF16::LegacyKeyImage>& key_images)
{
  outputs.clear();
  key_images.clear();
  Reader reader = {blob, 0, false};

  const std::uint64_t version = read_varint(reader);
  read_varint(reader);

  const std::uint64_t input_count = read_varint(reader);
  bool coinbase = false;
  for (std::uint64_t i = 0; i < input_count && !reader.failed; ++i)
  {
    const std::uint8_t tag = read_byte(reader);
    if (tag == 0xff)
    {
      read_varint(reader);
      coinbase = true;
    }
    else if (tag == 0x02)
    {
      read_varint(reader);
      const std::uint64_t offset_count = read_varint(reader);
      for (std::uint64_t k = 0; k < offset_count && !reader.failed; ++k)
      {
        read_varint(reader);
      }
      PQHF16::LegacyKeyImage key_image = {};
      read_into(reader, key_image.bytes);
      key_images.push_back(key_image);
    }
    else
    {
      return false;
    }
  }

  const std::uint64_t output_count = read_varint(reader);
  if (reader.failed || output_count > blob.size())
  {
    return false;
  }
  outputs.resize(output_count);
  for (std::uint64_t i = 0; i < output_count; ++i)
  {
    PQHF16::LegacyOwnedOutput& output = outputs[i];
    output.index = i;
    output.open_amount = read_varint(reader);
    const std::uint8_t tag = read_byte(reader);
    read_into(reader, output.owner_commitment.bytes);
    if (tag == 0x03)
    {
      read_byte(reader);
    }
    else if (tag != 0x02)
    {
      return false;
    }
  }

  const std::uint64_t extra_size = read_varint(reader);
  if (reader.failed || blob.size() - reader.position < extra_size)
  {
    return false;
  }
  ExtraKeys keys = {};
  read_extra(blob.subspan(reader.position, extra_size), keys);
  skip(reader, extra_size);
  for (std::uint64_t i = 0; i < output_count; ++i)
  {
    outputs[i].tx_key.bytes = keys.tx_key;
    outputs[i].tx_key_valid = keys.tx_key_valid;
    if (i < keys.aux_keys.size())
    {
      outputs[i].tx_aux_key.bytes = keys.aux_keys[i];
      outputs[i].tx_aux_key_valid = true;
    }
  }

  std::uint8_t rct_type = 0;
  if (version == 2)
  {
    rct_type = read_byte(reader);
  }
  if (rct_type == 0)
  {
    for (PQHF16::LegacyOwnedOutput& output : outputs)
    {
      output.open_amount_valid = true;
    }
    return !reader.failed && reader.position == blob.size() && (version == 1 || coinbase);
  }

  read_varint(reader);
  if (rct_type == 2)
  {
    skip(reader, 32 * input_count);
  }
  const bool short_form = (rct_type == 4 || rct_type == 5 || rct_type == 6);
  for (PQHF16::LegacyOwnedOutput& output : outputs)
  {
    output.open_amount = 0;
    if (short_form)
    {
      read_into(reader, output.encrypted_amount.bytes);
      output.encrypted_amount_valid = true;
    }
    else
    {
      read_into(reader, output.encrypted_mask_long.bytes);
      read_into(reader, output.encrypted_amount_long.bytes);
      output.encrypted_mask_and_amount_long_valid = true;
    }
  }
  for (PQHF16::LegacyOwnedOutput& output : outputs)
  {
    read_into(reader, output.amount_commitment.bytes);
    output.amount_commitment_valid = true;
  }
  return !reader.failed && reader.position == blob.size() && rct_type <= 6 && !coinbase;
}

const std::uint32_t MONEROD_DATABASE_VERSION = 5;

int main(int argc, char** argv)
{
  if (argc != 6)
  {
    std::cerr << "usage: " << argv[0] << " <lmdb dir> <outputs file> <key images file> <first tx id> <tx count>\n";
    return 2;
  }
  std::uint64_t first_tx = std::strtoull(argv[4], nullptr, 10);
  const std::uint64_t tx_limit = std::strtoull(argv[5], nullptr, 10);

  MDB_env* env;
  MDB_txn* txn;
  MDB_dbi txs_pruned;
  MDB_cursor* cursor;
  int rc = mdb_env_create(&env);
  if (rc == 0)
  {
    rc = mdb_env_set_maxdbs(env, 32);
  }
  if (rc == 0)
  {
    rc = mdb_env_open(env, argv[1], MDB_RDONLY, 0);
  }
  if (rc == 0)
  {
    rc = mdb_txn_begin(env, nullptr, MDB_RDONLY, &txn);
  }
  if (rc == 0)
  {
    rc = mdb_dbi_open(txn, "txs_pruned", MDB_INTEGERKEY, &txs_pruned);
  }
  if (rc == 0)
  {
    rc = mdb_cursor_open(txn, txs_pruned, &cursor);
  }
  if (rc != 0)
  {
    std::cerr << "cannot open the database: " << mdb_strerror(rc) << "\n";
    return 1;
  }

  MDB_dbi properties;
  rc = mdb_dbi_open(txn, "properties", 0, &properties);
  if (rc != 0)
  {
    std::cerr << "not a monerod database: it has no properties table: " << mdb_strerror(rc) << "\n";
    return 1;
  }
  char version_key[] = "version";
  MDB_val version_key_value = {sizeof(version_key), version_key};
  MDB_val version_value = {};
  rc = mdb_get(txn, properties, &version_key_value, &version_value);
  if (rc != 0 || version_value.mv_size != sizeof(std::uint32_t))
  {
    std::cerr << "not a monerod database: its properties table has no version\n";
    return 1;
  }
  std::uint32_t database_version = 0;
  std::memcpy(&database_version, version_value.mv_data, sizeof(database_version));
  if (database_version != MONEROD_DATABASE_VERSION)
  {
    std::cerr << "the database is of version " << database_version << ", this reads version " << MONEROD_DATABASE_VERSION << "\n";
    return 1;
  }

  std::ofstream outputs_file(argv[2], std::ios::binary);
  std::ofstream key_images_file(argv[3], std::ios::binary);
  if (!outputs_file || !key_images_file)
  {
    std::cerr << "cannot open the output files\n";
    return 1;
  }

  std::vector<PQHF16::LegacyOwnedOutput> outputs;
  std::vector<PQHF16::LegacyKeyImage> key_images;
  std::uint64_t tx_count = 0;
  MDB_val key = {sizeof(first_tx), &first_tx};
  MDB_val data;
  rc = mdb_cursor_get(cursor, &key, &data, MDB_SET);
  while (rc == 0 && (tx_limit == 0 || tx_count < tx_limit))
  {
    const std::span<const std::uint8_t> blob(static_cast<const std::uint8_t*>(data.mv_data), data.mv_size);
    if (!read_transaction(blob, outputs, key_images))
    {
      std::cerr << "transaction number " << tx_count << " from the first does not decode\n";
      return 1;
    }
    outputs_file.write(reinterpret_cast<const char*>(outputs.data()), outputs.size() * sizeof(PQHF16::LegacyOwnedOutput));
    key_images_file.write(reinterpret_cast<const char*>(key_images.data()), key_images.size() * sizeof(PQHF16::LegacyKeyImage));
    tx_count += 1;
    rc = mdb_cursor_get(cursor, &key, &data, MDB_NEXT);
  }
  if (rc != 0 && rc != MDB_NOTFOUND)
  {
    std::cerr << "reading the database failed: " << mdb_strerror(rc) << "\n";
    return 1;
  }

  outputs_file.close();
  key_images_file.close();
  if (!outputs_file || !key_images_file)
  {
    std::cerr << "writing the output files failed\n";
    return 1;
  }
  std::cout << tx_count << " transactions\n";
  return 0;
}
