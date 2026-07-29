# Find Signed Vulnerable Drivers in Bulk

A complete workflow for discovering signed vulnerable drivers (BYOVD) without manually reverse-engineering hundreds of binaries. This guide combines DeepZero, Claude AI, and VM verification to efficiently triage and confirm driver vulnerabilities.

**Results**: 90+ zero-days discovered in ~1,200 drivers using this methodology.

---

## Prerequisites

Before starting, ensure you have:

- **Claude Max Account** – Required for higher context limits and usage quotas to process large driver packs
- **DeepZero** – Open-source framework available at [https://github.com/416rehman/DeepZero](https://github.com/416rehman/DeepZero)
  - Requires Ghidra and Semgrep to be installed
- **Ghidra** – For decompiling driver dispatch routines
- **Semgrep** – For pattern-based vulnerability scanning
- **Snappy Driver Installer (SDI) Pack** – Large torrent collection of signed production drivers (`.sys`, `.inf`, `.cat` files)
- **Windows Test VM** – Isolated environment for safe driver loading and PoC execution

---

## Workflow Overview

### Phase 1: Initial Scanning & Analysis

#### Step 1: Collect Drivers
Download the Snappy Driver Installer (SDI) torrent pack containing signed production drivers. This provides a large dataset of real-world drivers to analyze.

#### Step 2: Run DeepZero
Execute DeepZero against the downloaded driver folder:

```bash
DeepZero /path/to/drivers
```

DeepZero will:
- Use Ghidra to decompile `IRP_MJ_DEVICE_CONTROL` dispatch handlers and callees
- Run Semgrep to detect patterns associated with vulnerable primitives:
  - Physical memory mapping (`MmMapIoSpace`, `MmGetPhysicalAddress`)
  - Port I/O operations (`in`/`out` instructions)
  - Raw pointer dereferences
  - MSR access (`rdmsr`/`wrmsr`)
  - Device handle operations

**Output Structure**:
```
work/loldrivers/<PACK>-<hash>/samples/<sample_id>/
├── state.json                          # metadata: imports, arch, signing, size, sha256
├── history.discover.data               # discovery phase results
├── history.assess                      # assessment results (vulnerable classification)
├── decompiled/
│   ├── dispatch_ioctl.c               # IRP_MJ_DEVICE_CONTROL handler
│   ├── driver_entry.c                 # driver initialization chain
│   └── ghidra_result.json             # device_name, symbolic_link, ioctl_handlers
└── findings.json                       # Semgrep vulnerability patterns
```

#### Step 3: Claude Static Analysis
Pass the DeepZero output directory to Claude. Claude will:
- Group duplicate drivers by family
- Perform static verification of all vulnerabilities
- Generate self-validating PoC scripts for VM testing

**Before processing, Claude reports**:

1. **Vulnerable sample count** – Total samples with `assessment.classification == "vulnerable"`
2. **x86 filtering** – Drivers with `machine_type == "I386"` are dropped (cannot load on x64 test VM). Report count and reason; do not count as pending work.
3. **Driver family collapse** – Consolidate x64 samples to distinct families by filename. Many packs contain multiple copies of the same driver; work is organized per family.
4. **Per-family coverage** – For each family, select one representative sample. Check siblings for material differences (different IOCTL sets, signing era differences, removed primitives in later builds). Report copy counts per family.

**Coverage tracking**: Always report progress as `<families examined> / <total families>`. Maintain a coverage table in the pack index. **Never declare a pack complete unless every family has been examined.**

---

### Phase 2: Static Triage

Before VM testing, perform parallel static analysis with one agent per driver family, followed by adversarial verification of every exploitability claim.

**Each triage agent establishes four evidence-based findings**:

#### 1. The Primitive
Trace every caller-supplied value from the system buffer to its sink:

- **Vulnerable sinks**: `MmMapIoSpace`, `MmGetPhysicalAddress`, `memcpy`/`memmove`, `in`/`out`, `rdmsr`/`wrmsr`, `HalGetBusDataByOffset`, `HalSetBusDataByOffset`, `MmFreeContiguousMemory`, `ObReferenceObjectByHandle`, `PsLookupProcessByProcessId`, `MmMapLockedPages`, raw pointer dereference

- **Bounds verification**: For each sink, determine if the handler bounds the input:
  - Length checks
  - Range checks
  - Allowlists (addresses, ports, registers, MSR numbers)
  - Driver constant substitution
  
  *Beware false bounds*: e.g., length checked against the caller's buffer size prevents overflow but does not constrain the target address.

#### 2. Reachability
- Is the device created in `DriverEntry` (no hardware required) or `AddDevice` (requires PnP node)?
- Does the driver use `IoCreateDevice` (no descriptor) or `IoCreateDeviceSecure` with SDDL?
- Is `FILE_DEVICE_SECURE_OPEN` set? If not, can trailing names bypass the descriptor?
- What does `IRP_MJ_CREATE` check? Only mark as "unprivileged-reachable" if a standard user can legitimately obtain a handle.

#### 3. Load Viability
Judge from real certificates in the package. Verify:
- Code integrity policy compatibility on target Windows build
- Check both binary signature and catalog (one example: a test-signed binary inside a valid WHQL catalog loaded successfully)

#### 4. First Experiment
- Exact control code (IOCTL) to trigger the vulnerability
- Exact input buffer layout and lengths
- What a positive result looks like
- Whether triggering it is destructive

**Priority ordering**:
1. Unprivileged-reachable vulnerabilities first
2. Then sort by severity
3. Note: Admin-to-kernel exploits do not cross security boundaries and rank lower than true privilege escalation

**Trust decompiled strings over `ghidra_result.json` when they conflict** – automated symlink extraction has been incorrect (e.g., reading `tvalz` as `tvalg`).

---

### Phase 3: VM Verification

The test machine is disposable. Verify every primitive, including destructive ones. Capture crash dumps and observable effects.

#### Per Driver Family:

1. **Locate the binary** by SHA-256 under the pack path. Confirm the hash on the VM after copying.

2. **Copy the complete package** (`.sys`, `.inf`, `.cat`). Preserve catalog filenames exactly as named in the INF's `CatalogFile` directive.

3. **Load the driver**:

   - **Legacy driver** (device created in `DriverEntry`):
     ```powershell
     sc create dz<name> type= kernel start= demand binPath= C:\dz_<name>\<file>.sys
     sc start dz<name>
     ```

   - **PnP driver** (device created in `AddDevice`):
     ```powershell
     # First, trust the signing certificate
     certutil -addstore -f "TrustedPublisher" <path_to_cert>
     
     # Create device node
     dz_devnode.rs <inf> <hwid> --create-only
     
     # Install driver
     pnputil /add-driver <INF> /install
     ```

4. **Confirm load state** – do not infer. Check:
   - `Get-PnpDevice`
   - `sc query dz<name>`
   - Event Viewer: `Microsoft-Windows-CodeIntegrity/Operational`
   - `C:\Windows\INF\setupapi.dev.log`
   - `CiTool -lp` (active policy set)

5. **Test reachability as unprivileged user** (via scheduled task to avoid elevated token inheritance):
   - Try the device symlink
   - Try `\\?\GLOBALROOT\Device\<name>`
   - Try trailing names below the device
   - Compare with administrator-level access to attribute failures to security descriptor vs. wrong device name

6. **Trigger the primitive** as unprivileged user:
   - Execute the PoC
   - **Verify writes independently**: read back in a separate unprivileged run (proof the write is not cached to a single process)
   - Restore any changed state

7. **For crashes**:
   - Fetch and analyze the crash dump
   - Quote the bug check code, faulting process name, and stack frames naming the driver and sink
   - Enable Driver Verifier special pool on the driver so overruns fault immediately rather than later in a different process

8. **Cleanup**:
   - Unload the driver
   - Remove the device node
   - Remove the driver package

---

### Phase 4: Verdict Classification

Every driver family receives exactly one classification with captured evidence:

- **Confirmed** – Primitive demonstrated on VM by unprivileged account. Place in `confirmed/` folder.

- **False Positive** – Driver bounds the input correctly. Name the specific check.

- **Cannot Load** – Refused by code integrity. Distinguish between:
  - **Cross-certificate policy** `{8f9cb695-5d48-48d6-a329-7202b44607e3}` – Refuses pre-2016 cross-signed drivers
  - **Vulnerable-driver blocklist** `{d2bda982-ccf6-4344-ac5b-0b44427b6816}` ("Microsoft Windows Driver Policy") – Different from cross-cert policy
  - Document which policy fired and when enforcement did/did not take effect

- **Hardware Gated** – Device object never created without specific hardware. Record how far the load progressed and what hardware is required.

---

## Deliverables Structure

```
research/<PACK>_findings/
├── README.md                           # Index: confirmed/unconfirmed tables, coverage table
├── confirmed/
│   ├── <sampleid8>-<NAME>/
│   │   ├── README.md                   # Overview of all defects
│   │   ├── METHODOLOGY.md              # How it was found and verified
│   │   ├── CVE-01-<slug>/
│   │   │   ├── README.md               # Defect description
│   │   │   ├── poc/*.rs                # Proof-of-concept code
│   │   │   └── evidence/               # Crash dumps, run logs
│   │   ├── poc/                        # Combined PoC sources
│   │   └── evidence/
│   │       ├── <binary.sys>
│   │       ├── <driver.inf>
│   │       ├── <driver.cat>
│   │       ├── decompiled/
│   │       └── builds/
│   │           └── <hash>-<tag>/       # Additional affected builds
└── unconfirmed/
    ├── <sampleid8>-<NAME>/
    │   ├── STATUS.md                   # What the defect is, what was tried, why unconfirmed
    │   ├── poc/
    │   └── evidence/
```

---

## Key Principles

- **Use VM isolation** – Drivers can crash or corrupt system state; always test in disposable VMs
- **Verify everything** – Do not rely on code review alone; demonstrate every exploit on the target platform
- **Document comprehensively** – Track what was attempted, results, and evidence
- **Parallelize static analysis** – Use Claude's ability to process multiple families simultaneously
- **Adversarial review** – Challenge every exploitability claim before VM testing; catch false positives early

---

## Common Pitfalls & Solutions

| Issue | Solution |
|-------|----------|
| "x86 drivers fail to load" | x86 drivers are architecture-incompatible; drop them from the workload |
| "Bounds look correct but aren't" | Trace the actual values. Bounds against caller buffer != bounds on target address |
| "Device won't open as unprivileged" | Check `IRP_MJ_CREATE` handler, device SDDL, and `FILE_DEVICE_SECURE_OPEN` flag |
| "Crash happens but driver already unloaded" | Enable Driver Verifier special pool to catch overruns at fault time |
| "Multiple copies of same driver" | Collapse to one family; check for material differences (IOCTL sets, versions) |

---

## References

- **DeepZero GitHub**: [https://github.com/416rehman/DeepZero](https://github.com/416rehman/DeepZero)
- **Windows Driver Code Integrity**: Microsoft Docs on code signing and policy enforcement
- **Semgrep**: Pattern-based static analysis for vulnerability detection

---

## Getting Started

1. Install Claude Max, DeepZero, Ghidra, Semgrep
2. Download SDI driver pack
3. Run: `DeepZero /path/to/drivers`
4. Pass output to Claude for static analysis and PoC generation
5. Prepare Windows test VM with driver verification disabled for non-whitelisted drivers
6. Execute PoCs in VM per the methodology above
7. Classify and document results

Good luck with your kernel research!
