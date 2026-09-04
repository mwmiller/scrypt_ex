defmodule Scrypt do
  @moduledoc """
  A pure Elixir implementation of the scrypt password-based key derivation
  function as specified in RFC 7914.

  The memory-hard core (Salsa20/8, BlockMix, ROMix) is implemented here in
  pure Elixir, building on the Salsa20 primitives exposed by the `salsa20`
  library. The PBKDF2-HMAC-SHA256 layers are provided by OTP's `:crypto`.

  The implementation is byte-exact against the reference algorithm: a given
  password, salt and parameter set always yields the same derived key across
  every platform and language (see `test/scrypt_test.exs` for the RFC 7914
  and third-party vectors).
  """
  import Bitwise

  @mod_2_32 0x100000000

  @doc """
  Derive a key of `keylen` bytes from `password` and `salt` using scrypt.

  ## Parameters

    * `password` - the input passphrase as a binary
    * `salt` - the salt as a binary
    * `n` - CPU/memory cost. A power of 2 greater than 1 (e.g. 2, 1024, 16384).
    * `r` - block size parameter
    * `p` - parallelization parameter
    * `keylen` - the derived key length in bytes

  Requires: `n` is a power of two `> 1`, `r > 0`, `p > 0` and `128*r*p < 2^30`.

  ## Examples

      iex> Scrypt.scrypt("", "", 16, 1, 1, 64) |> Base.encode16()
      "77D6576238657B203B19CA42C18A0497F16B4844E3074AE8DFDFFA3FEDE21442FCD0069DED0948F8326A753A0FC81F17E8D3E0FB2E0D3628CF35E20C38D18906"

      iex> Scrypt.scrypt("password", "NaCl", 1024, 8, 16, 64) |> Base.encode16()
      "FDBABE1C9D3472007856E7190D01E9FE7C6AD7CBC8237830E77376634B3731622EAF30D92E22A3886FF109279D9830DAC727AFB94A83EE6D8360CBDFA2CC0640"
  """
  @spec scrypt(binary, binary, pos_integer, pos_integer, pos_integer, pos_integer) :: binary
  def scrypt(password, salt, n, r, p, keylen) do
    unless valid_params?(n, r, p) do
      raise ArgumentError,
            "scrypt requires n a power of two greater than 1, r > 0, p > 0 and 128*r*p < 2^30"
    end

    blocksize = 128 * r

    b =
      password
      |> pbkdf2(salt, 1, blocksize * p)
      |> romix_all(n, r, p, blocksize, [])

    pbkdf2(password, b, 1, keylen)
  end

  @doc """
  Compute a single scrypt intermediate via the memory-hard ROMix on a
  `128 * r` byte block (RFC 7914, section 3).

  Exposed for testing against the reference intermediate values.
  """
  @spec romix(binary, pos_integer, pos_integer) :: binary
  def romix(block, n, r) when is_binary(block) do
    unless valid_romix?(n, r, byte_size(block)) do
      raise ArgumentError, "romix block must be 128*r bytes and n a power of two > 1"
    end

    x = split_words(block, 64, [])

    {v, x} =
      Enum.reduce(0..(n - 1), {[], x}, fn _, {vacc, xk} ->
        {[xk | vacc], do_blockmix(xk, r)}
      end)

    v = Enum.reverse(v)

    x =
      Enum.reduce(0..(n - 1), x, fn _, xk ->
        j = integerify(xk) |> rem(n)
        xk |> xor_words(Enum.at(v, j)) |> do_blockmix(r)
      end)

    join_words(x)
  end

  @doc """
  Run scryptBlockMix (RFC 7914, section 4) over a `128 * r` byte block.

  Exposed for testing against the RFC 7914 intermediate vectors.
  """
  @spec blockmix(binary, pos_integer) :: binary
  def blockmix(block, r) when is_binary(block) do
    block
    |> split_words(64, [])
    |> do_blockmix(r)
    |> join_words()
  end

  defp do_blockmix(words, r) do
    x = List.last(words)

    y =
      Enum.reduce(words, {[], x}, fn bi, {yacc, xk} ->
        next = xk |> xor_bytes(bi) |> salsa20_8()
        {[next | yacc], next}
      end)
      |> elem(0)
      |> Enum.reverse()

    evens = take_even(y, 2 * r)
    odds = take_odd(y, 2 * r)
    evens ++ odds
  end

  # Apply ROMix to each of the `p` blocks of `blocksize` bytes.
  defp romix_all(<<>>, _n, _r, _p, _bs, acc), do: acc |> Enum.reverse() |> join_words()

  defp romix_all(b, n, r, p, blocksize, acc) when byte_size(b) > 0 do
    <<block::binary-size(^blocksize), rest::binary>> = b
    romix_all(rest, n, r, p, blocksize, [romix(block, n, r) | acc])
  end

  defp valid_params?(n, r, p) do
    n > 1 and band(n, n - 1) == 0 and r > 0 and p > 0 and
      128 * r * p < 1 <<< 30
  end

  defp valid_romix?(n, r, size), do: n > 1 and band(n, n - 1) == 0 and 128 * r == size

  defp take_even(list, count), do: take_nth(list, count, 0)
  defp take_odd(list, count), do: take_nth(list, count, 1)

  defp take_nth([], _count, _parity), do: []

  defp take_nth(list, count, parity) do
    {kept, _} =
      Enum.with_index(list)
      |> Enum.reduce({[], count}, fn
        {v, idx}, {acc, ct} when ct > 0 and rem(idx, 2) == parity -> {[v | acc], ct - 1}
        _, {acc, ct} -> {acc, ct}
      end)

    Enum.reverse(kept)
  end

  # --- Salsa20/8 core ---

  # 64-byte block: 4 double rounds then add the input (RFC 7914, section 2).
  defp salsa20_8(<<block::binary-size(64)>>) do
    words = block |> words_le32([])
    z = Salsa20.doublerounds(words, 4)
    z |> sum_words(words) |> join_words_le32()
  end

  # --- Word helpers (little-endian 32-bit) ---

  defp words_le32(<<>>, acc), do: Enum.reverse(acc)

  defp words_le32(<<w::unsigned-little-32, rest::binary>>, acc),
    do: words_le32(rest, [w | acc])

  defp join_words_le32(words),
    do: words |> Enum.map(&Salsa20.littleendian_inv/1) |> join_words()

  defp sum_words(xs, ys),
    do: Enum.zip(xs, ys) |> Enum.map(fn {x, y} -> rem(x + y, @mod_2_32) end)

  # --- 64-byte word helpers ---

  defp split_words(<<>>, _word_bytes, acc), do: Enum.reverse(acc)

  defp split_words(bin, word_bytes, acc) do
    <<word::binary-size(^word_bytes), rest::binary>> = bin
    split_words(rest, word_bytes, [word | acc])
  end

  defp join_words(words), do: words |> Enum.join()

  defp xor_bytes(x, y) when byte_size(x) == byte_size(y) do
    :crypto.exor(x, y)
  end

  # Integerify (RFC 7914, section 3): the last 64-byte sub-block of `x`
  # (index 2r-1), interpreted as a little-endian integer.
  # `x` is a list of binary 64-byte words.
  defp integerify(words), do: List.last(words) |> :binary.decode_unsigned(:little)

  defp xor_words([], []), do: []
  defp xor_words([x | xs], [y | ys]), do: [xor_bytes(x, y) | xor_words(xs, ys)]

  defp pbkdf2(password, salt, iter, keylen) do
    :crypto.pbkdf2_hmac(:sha256, password, salt, iter, keylen)
  end
end
