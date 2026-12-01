# Source provenance

The executable snapshot was taken from `SOC_Portfolio_V3_Source_Evidence.zip` (`source/snapshot/`). All 10 Python application files are byte-identical to the separately provided `source.zip`; the seven original test files, configuration files, requirements and PowerShell scripts were preserved. [Source hashes](source-sha256.csv) identify these files. The snapshot combines historical M1–M4.7 patches and is not a fresh export of a running machine.

Repository packaging changes: `.gitignore` hardened for local data, credentials and captures; `.env.example` extended with empty Groq key/model; documentation, evidence selection and CI added. No production application logic was modified. No `.pyc`, live DB, PCAP or patch ZIP is distributed. The original lab UI includes Vietnamese labels; documentation is English.
