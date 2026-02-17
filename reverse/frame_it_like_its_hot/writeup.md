# Frame It Like It's Hot

**Flag:** `FENNEC{5k1pp4bl3_fr4m35_h1d3_vm_m4g1c}`

---

## Overview

The binary is a zstd-compressed file with multiple frames. Most of the interesting data isn't in the standard zstd data frames — it's hidden inside **skippable frames**, which the zstd spec defines as valid but tells decoders to silently ignore. The binary embeds a bytecode VM, an encrypted program, an encrypted expected output, and a fake flag decoy, all tucked away in frames that a normal `zstd -d` would throw away without a word.

---

## Zstd Skippable Frames

Zstd supports skippable frames with magic bytes in the range `0x184D2A50`–`0x184D2A5F`. They have a 4-byte little-endian size field and then arbitrary content. The spec says decoders should skip them. This makes them perfect for hiding data — any tool that just calls `ZSTD_decompress` will process the real data frames fine and never touch what's inside the skippable ones.

The file contains several:

| frame | content |
|---|---|
| skippable #1 | 256-byte substitution alphabet |
| skippable #2 | encrypted bytecode VM program |
| skippable #3 | encrypted expected flag output |
| skippable #4 | VM configuration (discipline code length, etc.) |
| skippable #5 | fake flag decoy |

---

## Reversing the File Structure

First step was parsing the frame structure manually. Each frame starts with a 4-byte magic:

```python
import struct

ZSTD_MAGIC     = 0xFD2FB528
SKIP_MAGIC_MIN = 0x184D2A50
SKIP_MAGIC_MAX = 0x184D2A5F

with open("challenge", "rb") as f:
    data = f.read()

pos = 0
frames = []
while pos < len(data):
    magic = struct.unpack_from("<I", data, pos)[0]
    if magic == ZSTD_MAGIC:
        # parse standard frame — just decompress it
        ...
    elif SKIP_MAGIC_MIN <= magic <= SKIP_MAGIC_MAX:
        size = struct.unpack_from("<I", data, pos + 4)[0]
        payload = data[pos + 8 : pos + 8 + size]
        frames.append((magic, payload))
        pos += 8 + size
```

Dumping all the skippable frame payloads showed the substitution alphabet as printable bytes, an obviously encrypted blob for the bytecode, and a cleartext fake flag near the end (`FENNEC{...fake...}`).

---

## The Bytecode VM

The reader binary implements a simple stack-based VM. Reversing it (or just reading the bytecode after decrypting it with the substitution alphabet) shows a program that:

1. Reads a "discipline code" from stdin (length defined in the config frame)
2. Runs each input byte through the substitution alphabet
3. Accumulates state through a series of VM opcodes (arithmetic, XOR, rotates)
4. Produces a final output buffer

The VM's last operation seeds a PRNG with the accumulated state. The seed `0xa2150bda` is what you get when you feed in the correct discipline code.

---

## The Encryption

The bytecode program and expected output are both encrypted with the same scheme: XOR with a keystream derived from the substitution alphabet. The alphabet is stored plaintext in skippable frame #1, which made this easy to reverse once the frame layout was understood.

Decrypting the expected output gives the ciphertext the VM is supposed to produce. Decrypting the bytecode gives the VM program. From there it's just a matter of working backwards through the VM logic to find what input produces `0xa2150bda` as the PRNG seed.

---

## Solving

Two approaches worked:

### Approach 1 — Static analysis

Read the decrypted bytecode, trace the state transformations by hand (or with a script that emulates the VM), and solve for the input. The substitution is a fixed permutation so it's invertible. The VM arithmetic after substitution was simple enough to reverse.

### Approach 2 — Brute force

The config frame specifies the discipline code length. Combined with the known substitution alphabet (only 256 possible byte values at each position), the search space was small enough to just try all combinations and check whether the PRNG seed matched `0xa2150bda`.

```python
import itertools

alphabet = # 256-byte substitution table from frame #1
code_len  = # from config frame

def vm_run(code):
    # emulate the VM, return final PRNG seed
    ...

for candidate in itertools.product(range(256), repeat=code_len):
    seed = vm_run(bytes(candidate))
    if seed == 0xa2150bda:
        print("discipline code:", bytes(candidate).hex())
        break
```

---

## Key Numbers

| value | meaning |
|---|---|
| `0xa2150bda` | correct PRNG seed — produced by the right input |
| `256` | substitution alphabet length |
| `0x184D2A50`–`0x184D2A5F` | zstd skippable frame magic range |

---

## Takeaway

The whole challenge is built around one fact: zstd's skippable frames are part of the format spec but invisible to standard tooling. A binary that "decompresses fine" can be carrying an entirely separate program in its ignored frames. Always parse the full frame structure, not just the decompressed output.

---

## References

- [zstd frame format spec](https://github.com/facebook/zstd/blob/dev/doc/zstd_compression_format.md#skippable-frames)
