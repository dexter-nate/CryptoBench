# CryptoBench

## 1. Project Overview

**CryptoBench** is an embedded benchmarking framework developed as part of the Master's thesis:

*Benchmarking Classical and Post-Quantum Cryptographic Algorithms on a Resource-Constrained IoT Device: Time and Energy Evaluation.*

The project investigates the practical implications of transitioning from Classical Cryptography (CC) to Post-Quantum Cryptography (PQC) on resource-constrained IoT devices.

It provides an experimental comparison of classical Elliptic Curve (EC)-based cryptographic schemes and their post-quantum Module-Lattice (ML)-based counterparts, focusing on Key Encapsulation Mechanisms (KEMs) and Digital Signature Algorithms (DSAs).

The evaluation considers execution time and current consumption across different NIST security levels and implementation backends.

The experiments were conducted on the **Nordic Semiconductor nRF9161 Development Kit (nRF9161 DK)**.

## 2. Project Structure

The repository is organized into multiple branches, each focusing on a specific cryptographic scheme and measurement type.

### Branches

The default branch is `MLKEM_time`. The other branches contain separate implementations or benchmarking configurations.

| Branch | Description |
|---|---|
| `MLKEM_time` | ML-KEM execution-time benchmarking. |
| `MLKEM_energy` | ML-KEM current-consumption and energy-related evaluation. |
| `MLDSA_time` | ML-DSA execution-time benchmarking. |
| `MLDSA_energy` | ML-DSA current-consumption and energy-related evaluation. |
| `ECKEM_time` | EC-KEM execution-time benchmarking. |
| `ECKEM_time_1` | Additional EC-KEM execution-time variant. |
| `ECKEM_energy` | EC-KEM current-consumption and energy-related evaluation. |
| `ECDSA_time` | EC-DSA execution-time benchmarking. |
| `ECDSA_time_1` | Additional EC-DSA execution-time variant. |
| `ECDSA_energy` | EC-DSA current-consumption and energy-related evaluation. |

The `_1` suffix identifies additional branches for the corresponding execution-time evaluations. Their specific differences are not documented in the branch listing.

## 3. Code Structure

The repository contains the source code and configuration files required to build and execute the benchmarking application.

| File / Directory | Description |
|---|---|
| `src/` | Application source code, including cryptographic implementations and benchmarking components. |
| `CMakeLists.txt` | CMake build configuration. |
| `prj.conf` | Zephyr project configuration. |
| `.gitignore` | Specifies files and directories excluded from version control. |

The exact implementation and configuration may differ between branches, depending on the cryptographic scheme and measurement being evaluated.

## 4. Cryptographic Implementations

Four cryptographic schemes were evaluated, covering both classical and post-quantum algorithms.

| Scheme | Cryptographic Family | Implementation Backend | Supported NIST Security Levels |
|---|---|---|---|
| EC-KEM | Classical | CC310 Hardware Accelerator / Oberon Software | Level 1 (CC310); Levels 1 and 3 (Oberon) |
| EC-DSA | Classical | CC310 Hardware Accelerator / Oberon Software | Level 1 (CC310); Levels 1 and 3 (Oberon) |
| ML-KEM | Post-Quantum | liboqs Software Library | Levels 1, 3 and 5 |
| ML-DSA | Post-Quantum | liboqs Software Library | Levels 2, 3 and 5 |

The classical implementations rely on the platform's CC310 hardware accelerator or the Oberon software backend.

The post-quantum implementations use the open-source **liboqs** library and run entirely in software. They are not integrated into the Trusted Firmware-M Secure Processing Environment (SPE).

## 5. Benchmarking Methodology

The benchmarking framework follows a five-phase lifecycle:

1. **Initialization:** Configures the device and prepares the cryptographic implementation.
2. **Warm-up:** Executes preliminary operations before collecting measurements.
3. **Measurement:** Collects execution-time and current-consumption data.
4. **Verification:** Checks the correctness of the cryptographic operations.
5. **Reporting:** Processes and presents the collected measurements.

### Execution Time

Execution-time measurements are collected using the Zephyr RTOS timing API.

For each operation, **1,000 samples** are collected to characterize its execution-time distribution.

The collected data are analyzed using descriptive statistical measures, including:

- Mean.
- Median.
- Standard deviation.
- Coefficient of variation.
- 95th percentile (P95).
- 99th percentile (P99).

### Current Consumption

Current-consumption measurements are acquired using the **Nordic Power Profiler Kit II (PPK2)**, connected in series with the development board's power supply.

The analysis relies on acquired current traces. In particular, the number of active regions exceeding a predefined current threshold is extracted as a proxy for computational load.

This approach accounts for the influence of the board's DC-DC converter switching behavior, which can dominate other current values.

### Data Visualization

The collected measurements can be analyzed and visualized through:

- Box plots.
- Violin plots.
- Empirical Cumulative Distribution Functions (ECDFs).
- Time series.

## 6. Technologies and Tools

### Hardware

- **nRF9161 DK:** Target embedded development platform.
- **Arm Cortex-M33:** 64 MHz processor.
- **CryptoCell-310 (CC310):** Hardware cryptographic accelerator.
- **Arm TrustZone:** Hardware isolation between Secure and Non-Secure Processing Environments.
- **Nordic Power Profiler Kit II (PPK2):** Current-consumption measurement tool.

### Software and Frameworks

- **C:** Embedded application development.
- **Zephyr RTOS:** Real-time operating system and timing API.
- **Nordic nRF Connect SDK:** Embedded software development environment.
- **CMake:** Build system.
- **Trusted Firmware-M (TF-M):** Secure Processing Environment implementation.
- **PSA APIs:** Standardized interfaces for secure services.
- **liboqs:** Open-source post-quantum cryptography library.
- **Oberon:** Software cryptographic backend.
- **CC310:** Hardware cryptographic backend.

## 7. How to Build and Run

The project targets the **nRF9161 DK** and relies on the Nordic nRF Connect SDK and Zephyr development environment.

### Requirements

Before building the project, ensure that the following components are installed and configured:

- Nordic nRF Connect SDK.
- Zephyr development environment and associated dependencies.
- CMake and the required build tools.
- Toolchain supported by the selected nRF Connect SDK version.
- nRF9161 DK.
- Nordic development and flashing tools.

### Build and Execution

1. Set up the Nordic nRF Connect SDK development environment.
2. Check out the branch corresponding to the cryptographic scheme and measurement type to be evaluated.
3. Open or configure the project using the nRF Connect SDK toolchain.
4. Build the application for the nRF9161 DK.
5. Flash the resulting firmware onto the development board.
6. Execute the application and collect the benchmark measurements.

The exact build configuration may depend on the selected branch and its project settings.

## 8. References

For further details on the cryptographic algorithms, benchmarking methodology, experimental setup, and evaluation results, refer to the bibliography and references included in the Master's Thesis.
