# ONNX Custom Operator Loading – Local Privilege Escalation

This repository documents a local privilege-escalation vulnerability in [ONNX](https://onnx.ai/) model-loading mechanism. Documented in [HackTricks](https://hacktricks.wiki/en/AI/AI-Models-RCE.html), it doesn't have a CVE.

The vulnerability arises from the combination of:

- A model manifest writable by an unprivileged user.
- A model package directory writable by that same user.
- ONNX Runtime loading native custom-operator libraries specified in the manifest.
- A model loader running with elevated privileges.

An attacker with write access to the model package can influence which native shared libraries are loaded by the model loader.

If the loader runs as root, this can result in arbitrary native code execution with root privileges.

## Affected Components

| Component | Details |
|---|---|
| Model format | ONNX |
| Runtime | ONNX Runtime |
| Tested runtime version | 1.31.0 |
| Operating system | Linux x86-64 |
| Loader language | Python |
| Native library format | ELF shared object (`.so`) |

## Technical Details

The model loader reads the manifest:

    manifest = json.loads(MANIFEST.read_text())

It then processes custom operator libraries:

    for relative in manifest.get("custom_ops", []):
        library = (PACKAGE / relative).resolve()

        if not inside(library):
            raise SystemExit("custom op path escapes package")

        options.register_custom_ops_library(str(library))

The `inside()` function checks whether the resolved library path is inside the model package.

However, this only prevents path traversal. It does not establish whether the library is trusted or whether an unprivileged user can modify it.

ONNX Runtime loads native shared libraries when registering [custom operators](https://onnxruntime.ai/docs/reference/operators/add-custom-op.html).

On Linux, ELF shared-library constructors can execute during library loading, before custom-operator registration completes.

Consequently, a writable model package can become a native-code execution boundary.

## Usage

Compile the binary with `g++ -shared -fPIC -o poc.so poc.cpp` and include the resulting `.so` in the ONNX manifest under `custom-operators`

## Root Cause

The primary issue is a trust-boundary violation.

The application trusts model-package contents that can be modified by an unprivileged account.

The path-containment check protects against directory traversal but does not protect against malicious files within the permitted directory.

The combination of writable model contents and privileged native-library loading creates the vulnerability.

## Proof of Concept

The proof of concept demonstrates that a custom shared library can execute native initialization code when loaded through the model-loading process.

The test environment used:

- ONNX Runtime 1.31.0.
- Linux x86-64.
- A writable model package.
- A manifest containing a custom operator library entry.

The observed behavior confirmed that native library initialization occurred during custom-operator loading.

The effective UID observed by the test determines the privilege context in which the code executed.

**Important:** Library loading in an unprivileged diagnostic process proves native library loading, but root privilege escalation must be verified against the actual root-owned service.

## Security Impact

If the model loader runs as root, an attacker with write access to the model package may be able to:

- Execute arbitrary native code as root.
- Access files restricted to root.
- Modify system configuration.
- Compromise the host.
- Establish persistence.

This represents a potential complete compromise of the affected host.

## Security Classification

| Category | Classification |
|---|---|
| Weakness | CWE-250 – Execution with Unnecessary Privileges |
| Related weakness | CWE-829 – Inclusion of Functionality from Untrusted Control Sphere |
| Attack vector | Local |
| Required access | Write access to model package, write access to the manifest |
| Potential impact | Root-level code execution |
| Confidentiality | High |
| Integrity | High |
| Availability | High |

## Remediation

### 1. Restrict model package permissions

Ensure unprivileged users cannot modify model files or manifests.

    chown -R root:root /var/lib/models
    chmod -R go-w /var/lib/models

### 2. Restrict custom operator loading

Do not load custom operators from user-writable directories.

If custom operators are unnecessary, disable their loading entirely.

### 3. Verify library integrity

Use trusted ownership, permissions, and cryptographic hashes to validate custom operator libraries before loading them.

### 4. Reduce loader privileges

Run model loading under a dedicated unprivileged service account rather than root.

### 5. Separate model ingestion from inference

Treat uploaded models and their associated files as untrusted input.

Perform validation and conversion in a restricted environment before making models available to the inference service.

## Conclusion

The vulnerability demonstrates how an apparently safe path-containment check can fail to protect a privileged application from untrusted native code.

The central security issue is not ONNX model parsing itself. It is the loading of attacker-controlled native shared libraries by a privileged process.

**Model packages must be treated as untrusted unless their ownership and integrity are explicitly enforced.**
