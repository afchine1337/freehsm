# FreeHSM C --- Hardened DRBG (v1.1.0)

This document describes the random-number-generation pipeline used by FreeHSM C, the NIST SP 800-90B health tests applied to every output, and the operational guidance for monitoring the DRBG in production.

---

## 1. Pipeline overview

```
[getrandom]   [RDRAND]   [/dev/urandom]   [TSC jitter]
     \           \             /              /
      +-----------+-----+-----+--------------+
                        v
                   SHA-384 conditioner  (SP 800-90C §3.1)
                        v
                  RAND_add (OpenSSL FIPS)
                        v
              RAND_bytes  (CTR_DRBG-AES-256, FIPS provider)
                        v
       [RCT] -- [APT] -- [CRNGT]   (SP 800-90B §4)
                        v
                  caller's buffer
```

The four entropy sources are aggregated, conditioned by SHA-384, then injected via `RAND_add` into OpenSSL's FIPS-validated CTR_DRBG-AES-256. The DRBG output passes through three NIST SP 800-90B health tests on the way back to the caller.

---

## 2. Entropy sources

| Source | Min-entropy estimate | Probe order | Bitmask (in stats) |
|---|---|---|---|
| `getrandom(2)` (Linux ≥ 3.17) | ~7.9 bit/byte (kernel CRNG, blocked until seeded) | 1st | `0x1` |
| RDRAND (Intel x86_64) | ~7.9 bit/byte (vendor-trusted) | 2nd | `0x2` |
| `/dev/urandom` | ~7 bit/byte (conservative, non-blocking variant of /dev/random) | 3rd | `0x4` |
| TSC jitter | ~4 bit/byte (CPU scheduling timing) | 4th | `0x8` |

The module logs which sources contributed bytes at every reseed. If a source becomes unavailable at runtime (e.g. RDRAND disabled via Intel microcode update), the bitmask reflects the change.

If ALL sources fail, `fhsm_drbg_init` returns `FHSM_RV_RNG_FAILURE` and the module enters error state. On a typical Linux server, `getrandom` and `/dev/urandom` are guaranteed available, so this is effectively impossible.

---

## 3. Health tests

### 3.1 Repetition Count Test (RCT)

NIST SP 800-90B §4.4.1. Detects a stuck DRBG output (e.g. fault inducing a constant byte).

| Parameter | Value |
|---|---|
| α (type-I error probability) | 2^-40 |
| H (nominal min-entropy per byte) | 8 |
| Cutoff C | 6 successive identical bytes |

A cutoff of 6 means that 6 identical bytes in a row triggers the alarm. The probability of this happening on a healthy DRBG is < 2^-40 per call.

### 3.2 Adaptive Proportion Test (APT)

NIST SP 800-90B §4.4.2. Detects statistical drift (e.g. a slow-failing entropy source biasing the DRBG toward a value).

| Parameter | Value |
|---|---|
| α | 2^-40 |
| W (window size, samples) | 512 |
| Cutoff C | 51 occurrences of any single byte value in 512 |

For 8-bit samples and α=2^-40, the cutoff is computed from the inverse binomial CDF (table in NIST SP 800-90B Appendix C).

### 3.3 Continuous RNG Test (CRNGT)

NIST SP 800-90B §4.4.3. The simplest catastrophic-failure detector : the DRBG should never emit the same 128-bit block twice in a row.

| Parameter | Value |
|---|---|
| Block size | 16 bytes (128 bits) |
| Compared on | every fhsm_rng_bytes call ≥ 16 bytes |
| False-positive rate | 2^-128 per call (effectively zero) |

---

## 4. Reseed policy

| Trigger | Threshold |
|---|---|
| Bytes emitted since last reseed | 1 MiB |
| Wall-clock since last reseed | 3600 s (1 h) |

Either trigger fires a reseed. NIST SP 800-90A §10.2.1.5 allows up to 2^48 generate calls between reseeds for CTR_DRBG-AES, so our policy is conservative by 40 orders of magnitude. The cost is ~50 µs per reseed (one SHA-256 + 4 syscalls).

A reseed can also be forced manually by calling `fhsm_drbg_reseed()`. This is useful :
- After `fork(2)` (the child must reseed to avoid output collision)
- After a long idle period (e.g. cron-scheduled tasks)
- Before generating a long-term key (defense-in-depth)

---

## 5. Failure handling

A health-test alarm (RCT, APT or CRNGT) is a **Category 1 incident** :

1. The module is immediately latched into `FHSM_STATE_ERROR`.
2. The current output buffer is zeroized before being returned (or rather, returned all-zero with `FHSM_RV_RNG_FAILURE`).
3. All subsequent `C_*` calls return `CKR_DEVICE_ERROR`.
4. The operator MUST restart the service. The audit log preserves the alarm event.

If RCT/APT/CRNGT fires on a freshly-rebooted machine, the cause is almost certainly hardware fault — not a transient condition. Treat as a hardware compromise.

---

## 6. Operational monitoring

```c
fhsm_drbg_stats_t s;
fhsm_drbg_get_stats(&s);
printf("bytes=%lu reseeds=%u sources=0x%x\n",
       (unsigned long)s.bytes_emitted, s.reseeds, s.entropy_sources_active);
```

Recommended monitoring :
- Alert if `entropy_sources_active != 0xF` (one of the four expected sources is unavailable)
- Alert if `reseeds` does not match the expected rate (bytes_emitted / 1 MiB, modulo time-based reseeds)
- Page on any non-zero `*_failures` counter

---

## 7. CAVP coverage

The DRBG itself is the FIPS-validated OpenSSL CTR_DRBG-AES-256 (cert #4282). FreeHSM C inherits CAVP coverage from that certificate. The hardening layer (RCT, APT, CRNGT, conditioning) is implementation-specific and does not require its own CAVP run, but should be exercised at the SubGT (Sub-Granular Testing) level during the CST lab review.

The lab will additionally request :
- Source code review of `src/fhsm_drbg.c`
- A demonstration that RCT and APT fire when fed an artificially-biased stream
- A test that `fhsm_drbg_reseed` correctly produces independent output streams

---

## 8. A hardware random number generator (USB TRNG)

FreeHSM has no driver for a hardware random number generator, and none is planned (ROADMAP idea B4, a multi-source pool, is unscheduled). A USB TRNG — Infinite Noise, OneRNG, TrueRNG, SwiftRNG, and the like — is used through the kernel instead, and that is the recommended way.

### 8.1 How its output reaches the module

Every random byte the module uses comes from OpenSSL's DRBG: `C_GenerateRandom`, key generation, IVs, salts, the token's data-encryption key. That DRBG is seeded by OpenSSL from `getrandom(2)`. The module's own pipeline (§1) adds `getrandom(2)`, RDRAND, `/dev/urandom` and TSC jitter as additional input. Both draw on the kernel's pool. A device that feeds that pool therefore contributes to everything the module does, with no change to the module and no configuration.

Feeding the kernel rather than the module has two advantages:

- **The device is mixed, not trusted alone.** The kernel combines it with its other sources (interrupt timing, CPU jitter, RDRAND/RDSEED where present). A device that fails, or that was built to fail, degrades the input instead of becoming the only source of every key.
- **One path, not two.** For the module to read the device itself, it would also have to replace OpenSSL's seed source, or key generation would never see the device. That is a provider of its own, per device family.

The cost: the module cannot tell whether the device is plugged in and contributing. `fhsm_drbg_get_stats` (§6) reports the module's four sources, all of which read the kernel or the CPU. Watching the device is the job of the daemon that feeds it.

### 8.2 Plugging one in

There are three ways a device feeds the kernel, depending on how it presents itself:

- **A kernel `hw_random` driver** (for instance `chaoskey`). The device appears as `/dev/hwrng`, and the kernel reads it on its own once the driver declares a quality. Check:

  ```bash
  cat /sys/class/misc/hw_random/rng_available /sys/class/misc/hw_random/rng_current
  ```

- **The device's own daemon.** Infinite Noise is packaged in Debian as `infnoise`; its daemon writes to the kernel pool (`infnoise --dev-random`).
- **`rngd`** (from `rng-tools`), for devices that present a USB serial port (USB CDC, `/dev/ttyACM*`), such as TrueRNG and OneRNG: `rngd` reads the port and injects into the pool. Point it at the device in its configuration (`-r /dev/ttyACM0` on the versions that take it).

Since Linux 5.18, `/proc/sys/kernel/random/entropy_avail` reads 256 once the pool is initialized, whatever feeds it. It does not show that a device contributes. Use the daemon's own status or logs.

### 8.3 Evaluating the device

To assess the physical source (SP 800-90B min-entropy estimation, BSI AIS 31), read the device directly, before any cryptographic conditioning: `infnoise --raw`, or the serial port for the CDC devices. Do not read `/dev/random` or `/dev/urandom`: their output has gone through the kernel's generator, which looks random whatever the device does, and says nothing about the device. Statistical suites (Dieharder, NIST STS) passing is necessary, not sufficient.

### 8.4 What it does not change

- In a FIPS-conformant run (signed module, OpenSSL FIPS provider), the entropy the provider sees is defined by the provider's own entropy source and its validation. A device feeding the kernel pool does not extend that boundary or its claims.
- The health tests (§3) still run on the module's output. They detect a stuck or biased generator, not a weak seed. A good device raises the quality of the seed; it does not replace the tests.

---

## 9. References

- NIST SP 800-90A Rev 1 : DRBG specification (CTR_DRBG)
- NIST SP 800-90B : Entropy source validation requirements (RCT + APT)
- NIST SP 800-90C : DRBG construction (conditioning + reseed)
- RFC 4086 : Randomness Requirements for Security
- FIPS 140-3 Implementation Guidance §7.10.3 : Continuous random number generator test
