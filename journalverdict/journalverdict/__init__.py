"""journalverdict: two-journal local security-lock verdict engine.

Public surface:
    canonical  - deterministic JSON byte encoding
    frames     - sealed log frames, synthetic signatures, CRC validation
    topology   - physical domains, mirrors, sector prefix reconstruction
    policy     - generation state, quorum/ACL/token authorization rules
    recover    - legal-world reconstruction and verdict classification
    engine     - online commit simulation with crash-point injection
    writeplan  - minimum-cost durable write-path search
    cli        - JSON command line entry point
"""

__version__ = "1.0.0"
