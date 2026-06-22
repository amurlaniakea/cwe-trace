"""
CWE-Trace: CWE Taxonomy

Common Weakness Enumeration (CWE) hierarchy for vulnerability classification.
Based on MITRE CWE-1000 (Research Concepts) taxonomy.

Copyright (C) 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
License: AGPL-3.0
"""

from __future__ import annotations

from .models import CWENode


# ==========================================
# CWE-1000 Research Concepts (Simplified)
# Top-level categories and common CWEs
# ==========================================

CWE_TAXONOMY: dict[str, CWENode] = {
    # Top level (CWE-1000)
    "CWE-1000": CWENode("CWE-1000", "Software Weaknesses", None, 0),

    # Level 1 — Major categories
    "CWE-118": CWENode("CWE-118", "Incorrect Access of Indexable Resource", "CWE-1000", 1),
    "CWE-119": CWENode("CWE-119", "Improper Restriction of Operations within Memory Buffer", "CWE-1000", 1),
    "CWE-120": CWENode("CWE-120", "Buffer Copy without Checking Size of Input", "CWE-119", 2),
    "CWE-121": CWENode("CWE-121", "Stack-based Buffer Overflow", "CWE-120", 3),
    "CWE-122": CWENode("CWE-122", "Heap-based Buffer Overflow", "CWE-120", 3),
    "CWE-125": CWENode("CWE-125", "Out-of-bounds Read", "CWE-119", 2),
    "CWE-126": CWENode("CWE-126", "Buffer Over-read", "CWE-125", 3),
    "CWE-127": CWENode("CWE-127", "Buffer Under-read", "CWE-125", 3),
    "CWE-129": CWENode("CWE-129", "Improper Validation of Array Index", "CWE-118", 2),
    "CWE-131": CWENode("CWE-131", "Incorrect Calculation of Buffer Size", "CWE-119", 2),
    "CWE-134": CWENode("CWE-134", "Use of Externally-Controlled Format String", "CWE-119", 2),
    "CWE-170": CWENode("CWE-170", "Improper Null Termination", "CWE-119", 2),
    "CWE-189": CWENode("CWE-189", "Numeric Errors", "CWE-1000", 1),
    "CWE-190": CWENode("CWE-190", "Integer Overflow or Wraparound", "CWE-189", 2),
    "CWE-191": CWENode("CWE-191", "Integer Underflow", "CWE-190", 3),
    "CWE-194": CWENode("CWE-194", "Unexpected Sign Extension", "CWE-189", 2),
    "CWE-195": CWENode("CWE-195", "Signed to Unsigned Conversion Error", "CWE-189", 2),
    "CWE-196": CWENode("CWE-196", "Unsigned to Signed Conversion Error", "CWE-189", 2),
    "CWE-200": CWENode("CWE-200", "Exposure of Sensitive Information", "CWE-1000", 1),
    "CWE-201": CWENode("CWE-201", "Insertion of Sensitive Information Into Sent Data", "CWE-200", 2),
    "CWE-202": CWENode("CWE-202", "Exposure of Sensitive Information Through Data Queries", "CWE-200", 2),
    "CWE-203": CWENode("CWE-203", "Observable Discrepancy", "CWE-200", 2),
    "CWE-204": CWENode("CWE-204", "Observable Response Discrepancy", "CWE-203", 3),
    "CWE-208": CWENode("CWE-208", "Observable Timing Discrepancy", "CWE-203", 3),
    "CWE-212": CWENode("CWE-212", "Improper Removal of Sensitive Information", "CWE-200", 2),
    "CWE-214": CWENode("CWE-214", "Invocation of Process Using Visible Sensitive Information", "CWE-200", 2),
    "CWE-215": CWENode("CWE-215", "Insertion of Sensitive Information Into Debugging Code", "CWE-200", 2),
    "CWE-221": CWENode("CWE-221", "Information Loss or Omission", "CWE-200", 2),
    "CWE-244": CWENode("CWE-244", "Improper Clearing of Heap Memory Before Release", "CWE-200", 2),
    "CWE-248": CWENode("CWE-248", "Uncaught Exception", "CWE-705", 2),
    "CWE-252": CWENode("CWE-252", "Unchecked Return Value", "CWE-754", 2),
    "CWE-253": CWENode("CWE-253", "Incorrect Check of Function Return Value", "CWE-252", 3),
    "CWE-362": CWENode("CWE-362", "Concurrent Execution using Shared Resource", "CWE-1000", 1),
    "CWE-364": CWENode("CWE-364", "Signal Handler Race Condition", "CWE-362", 2),
    "CWE-366": CWENode("CWE-366", "Race Condition within a Thread", "CWE-362", 2),
    "CWE-367": CWENode("CWE-367", "Time-of-check Time-of-use Race Condition", "CWE-362", 2),
    "CWE-369": CWENode("CWE-369", "Divide By Zero", "CWE-189", 2),
    "CWE-377": CWENode("CWE-377", "Insecure Temporary File", "CWE-1000", 1),
    "CWE-390": CWENode("CWE-390", "Detection of Error Condition Without Action", "CWE-754", 2),
    "CWE-391": CWENode("CWE-391", "Unchecked Error Condition", "CWE-754", 2),
    "CWE-394": CWENode("CWE-394", "Unexpected Status Code or Return Value", "CWE-754", 2),
    "CWE-395": CWENode("CWE-395", "Use of NullPointerException Catch to Detect NULL Pointer Dereference", "CWE-754", 2),
    "CWE-396": CWENode("CWE-396", "Declaration of Catch for Generic Exception", "CWE-754", 2),
    "CWE-397": CWENode("CWE-397", "Declaration of Throws for Generic Exception", "CWE-754", 2),
    "CWE-400": CWENode("CWE-400", "Uncontrolled Resource Consumption", "CWE-1000", 1),
    "CWE-401": CWENode("CWE-401", "Missing Release of Memory after Effective Lifetime", "CWE-400", 2),
    "CWE-404": CWENode("CWE-404", "Improper Resource Shutdown or Release", "CWE-400", 2),
    "CWE-415": CWENode("CWE-415", "Double Free", "CWE-404", 3),
    "CWE-416": CWENode("CWE-416", "Use After Free", "CWE-404", 3),
    "CWE-457": CWENode("CWE-457", "Use of Uninitialized Variable", "CWE-1000", 1),
    "CWE-459": CWENode("CWE-459", "Incomplete Cleanup", "CWE-404", 2),
    "CWE-464": CWENode("CWE-464", "Addition of Data Structure Sentinel", "CWE-1000", 1),
    "CWE-468": CWENode("CWE-468", "Incorrect Pointer Scaling", "CWE-118", 2),
    "CWE-469": CWENode("CWE-469", "Use of Pointer Subtraction to Determine Size", "CWE-118", 2),
    "CWE-476": CWENode("CWE-476", "NULL Pointer Dereference", "CWE-1000", 1),
    "CWE-480": CWENode("CWE-480", "Use of Incorrect Operator", "CWE-1000", 1),
    "CWE-481": CWENode("CWE-481", "Assigning instead of Comparing", "CWE-480", 2),
    "CWE-482": CWENode("CWE-482", "Comparing instead of Assigning", "CWE-480", 2),
    "CWE-483": CWENode("CWE-483", "Incorrect Block Delimitation", "CWE-1000", 1),
    "CWE-484": CWENode("CWE-484", "Omitted Break Statement in Switch", "CWE-1000", 1),
    "CWE-561": CWENode("CWE-561", "Dead Code", "CWE-1000", 1),
    "CWE-562": CWENode("CWE-562", "Return of Stack Variable Address", "CWE-1000", 1),
    "CWE-563": CWENode("CWE-563", "Assignment of Unused Variable", "CWE-1000", 1),
    "CWE-590": CWENode("CWE-590", "Free of Memory not on the Heap", "CWE-404", 2),
    "CWE-662": CWENode("CWE-662", "Improper Synchronization", "CWE-362", 2),
    "CWE-664": CWENode("CWE-664", "Improper Control of a Resource Through its Lifetime", "CWE-1000", 1),
    "CWE-665": CWENode("CWE-665", "Improper Initialization", "CWE-1000", 1),
    "CWE-667": CWENode("CWE-667", "Improper Locking", "CWE-662", 2),
    "CWE-670": CWENode("CWE-670", "Control Flow Deviation with Incorrect Control Flow Modifier", "CWE-1000", 1),
    "CWE-672": CWENode("CWE-672", "Operation on a Resource after Expiration or Release", "CWE-664", 2),
    "CWE-674": CWENode("CWE-674", "Uncontrolled Recursion", "CWE-400", 2),
    "CWE-675": CWENode("CWE-675", "Multiple Operations on Resource in Single-Operation Context", "CWE-664", 2),
    "CWE-676": CWENode("CWE-676", "Use of Potentially Dangerous Function", "CWE-1000", 1),
    "CWE-681": CWENode("CWE-681", "Incorrect Conversion between Numeric Types", "CWE-189", 2),
    "CWE-682": CWENode("CWE-682", "Incorrect Calculation", "CWE-189", 2),
    "CWE-686": CWENode("CWE-686", "Function Call with Incorrect Argument Type", "CWE-1000", 1),
    "CWE-688": CWENode("CWE-688", "Function Call with Incorrect Variable or Reference as Argument", "CWE-1000", 1),
    "CWE-691": CWENode("CWE-691", "Insufficient Control Flow Management", "CWE-1000", 1),
    "CWE-693": CWENode("CWE-693", "Protection Mechanism Failure", "CWE-1000", 1),
    "CWE-694": CWENode("CWE-694", "Use of Multiple Resources with Duplicate Identifier", "CWE-1000", 1),
    "CWE-696": CWENode("CWE-696", "Incorrect Behavior Order", "CWE-691", 2),
    "CWE-697": CWENode("CWE-697", "Incorrect Comparison", "CWE-1000", 1),
    "CWE-703": CWENode("CWE-703", "Improper Check or Handling of Exceptional Conditions", "CWE-1000", 1),
    "CWE-704": CWENode("CWE-704", "Incorrect Type Conversion or Cast", "CWE-1000", 1),
    "CWE-705": CWENode("CWE-705", "Incorrect Control Flow Scoping", "CWE-1000", 1),
    "CWE-706": CWENode("CWE-706", "Use of Incorrectly-Resolved Name or Reference", "CWE-1000", 1),
    "CWE-710": CWENode("CWE-710", "Improper Adherence to Coding Standards", "CWE-1000", 1),
    "CWE-754": CWENode("CWE-754", "Improper Check for Unusual or Exceptional Conditions", "CWE-703", 2),
    "CWE-755": CWENode("CWE-755", "Improper Handling of Exceptional Conditions", "CWE-703", 2),
    "CWE-763": CWENode("CWE-763", "Release of Invalid Pointer or Reference", "CWE-404", 2),
    "CWE-769": CWENode("CWE-769", "Uncontrolled File Descriptor Consumption", "CWE-400", 2),
    "CWE-770": CWENode("CWE-770", "Allocation of Resources Without Limits or Throttling", "CWE-400", 2),
    "CWE-771": CWENode("CWE-771", "Missing Reference to Active Allocated Resource", "CWE-400", 2),
    "CWE-772": CWENode("CWE-772", "Missing Release of Resource after Effective Lifetime", "CWE-400", 2),
    "CWE-773": CWENode("CWE-773", "Missing Reference to Active File Descriptor or Handle", "CWE-400", 2),
    "CWE-775": CWENode("CWE-775", "Missing Release of File Descriptor or Handle after Effective Lifetime", "CWE-400", 2),
    "CWE-787": CWENode("CWE-787", "Out-of-bounds Write", "CWE-119", 2),
    "CWE-788": CWENode("CWE-788", "Access of Memory Location After End of Buffer", "CWE-119", 2),
    "CWE-798": CWENode("CWE-798", "Use of Hard-coded Credentials", "CWE-1000", 1),
    "CWE-805": CWENode("CWE-805", "Buffer Access with Incorrect Length Value", "CWE-119", 2),
    "CWE-807": CWENode("CWE-807", "Reliance on Untrusted Inputs in a Security Decision", "CWE-693", 2),
    "CWE-822": CWENode("CWE-822", "Untrusted Pointer Dereference", "CWE-119", 2),
    "CWE-824": CWENode("CWE-824", "Access of Uninitialized Pointer", "CWE-457", 2),
    "CWE-835": CWENode("CWE-835", "Loop with Unreachable Exit Condition", "CWE-691", 2),
    "CWE-843": CWENode("CWE-843", "Access of Resource Using Incompatible Type", "CWE-704", 2),
    "CWE-908": CWENode("CWE-908", "Use of Uninitialized Resource", "CWE-665", 2),
    "CWE-909": CWENode("CWE-909", "Missing Initialization of Resource", "CWE-665", 2),
    "CWE-911": CWENode("CWE-911", "Improper Update of Reference Count", "CWE-664", 2),
    "CWE-943": CWENode("CWE-943", "Improper Neutralization of Special Elements in Data Query Logic", "CWE-1000", 1),
    "CWE-1176": CWENode("CWE-1176", "Inefficient CPU Computation", "CWE-1000", 1),
    "CWE-1187": CWENode("CWE-1187", "DEPRECATED: Use of Uninitialized Resource", "CWE-665", 2),
    "CWE-1191": CWENode("CWE-1191", "On-Chip Debug and Test Interface With Improper Access Control", "CWE-1000", 1),
    "CWE-1220": CWENode("CWE-1220", "Insufficient Granularity of Access Control", "CWE-693", 2),
    "CWE-1236": CWENode("CWE-1236", "Improper Neutralization of Formula Elements in a CSV File", "CWE-1000", 1),
    "CWE-1254": CWENode("CWE-1254", "Incorrect Comparison Logic Granularity", "CWE-697", 2),
    "CWE-1284": CWENode("CWE-1284", "Improper Validation of Specified Quantity in Input", "CWE-1000", 1),
    "CWE-1285": CWENode("CWE-1285", "Improper Validation of Specified Index, Position, or Offset in Input", "CWE-1000", 1),
    "CWE-1286": CWENode("CWE-1286", "Improper Validation of Syntactic Correctness of Input", "CWE-1000", 1),
    "CWE-1287": CWENode("CWE-1287", "Improper Validation of Specified Type of Input", "CWE-1000", 1),
    "CWE-1288": CWENode("CWE-1288", "Improper Validation of Consistency within Input", "CWE-1000", 1),
    "CWE-1289": CWENode("CWE-1289", "Improper Validation of Unsafe Equivalence in Input", "CWE-1000", 1),
    "CWE-1290": CWENode("CWE-1290", "Incorrect Decoding of Security Identifiers", "CWE-1000", 1),
    "CWE-1291": CWENode("CWE-1291", "Public Key Re-use for Signing and Encryption", "CWE-1000", 1),
    "CWE-1292": CWENode("CWE-1292", "Incorrect Conversion of Security Identifiers", "CWE-1000", 1),
    "CWE-1293": CWENode("CWE-1293", "Missing Source Correlation of Multiple Independent Data", "CWE-1000", 1),
    "CWE-1294": CWENode("CWE-1294", "Inconsistent Interpretation of Security Identifiers", "CWE-1000", 1),
    "CWE-1295": CWENode("CWE-1295", "Incorrect Semantic Interpretation of Security Identifiers", "CWE-1000", 1),
    "CWE-1296": CWENode("CWE-1296", "Improper Handling of Sensitive Information in Virtual/Container Environments", "CWE-200", 2),
    "CWE-1297": CWENode("CWE-1297", "Unprotected Transport of Sensitive Information in Virtual/Container Environments", "CWE-200", 2),
    "CWE-1298": CWENode("CWE-1298", "Missing Protection Against Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1299": CWENode("CWE-1299", "Missing Protection Mechanism for Hardware Separation", "CWE-693", 2),
    "CWE-1300": CWENode("CWE-1300", "Improper Protection of Physical Side Channels", "CWE-1000", 1),
    "CWE-1301": CWENode("CWE-1301", "Insufficient or Incomplete Data Removal within a Component", "CWE-200", 2),
    "CWE-1302": CWENode("CWE-1302", "Missing Security Identifier Association", "CWE-1000", 1),
    "CWE-1303": CWENode("CWE-1303", "Non-Transparent Sharing of Microarchitectural Resources", "CWE-1000", 1),
    "CWE-1304": CWENode("CWE-1304", "Improperly Preserved Integrity of Hardware Configuration State", "CWE-1000", 1),
    "CWE-1310": CWENode("CWE-1310", "Missing Ability to Patch ROM Code", "CWE-1000", 1),
    "CWE-1311": CWENode("CWE-1311", "Improper Translation of Security Attributes by Firmware", "CWE-1000", 1),
    "CWE-1312": CWENode("CWE-1312", "Missing Protection for Mirrored Regions in On-Chip Fabric Firewall", "CWE-1000", 1),
    "CWE-1313": CWENode("CWE-1313", "Hardware Allows Activation of Test or Debug Logic at Runtime", "CWE-1000", 1),
    "CWE-1314": CWENode("CWE-1314", "Missing Write Protection for Parametric Data Values", "CWE-1000", 1),
    "CWE-1315": CWENode("CWE-1315", "Improper Setting of Bus Control Attributes in ROM", "CWE-1000", 1),
    "CWE-1316": CWENode("CWE-1316", "Fabric-Address Map Allows Unprivileged Access to Privileged Resources", "CWE-1000", 1),
    "CWE-1317": CWENode("CWE-1317", "Improper Access Control to Secure Side Channels", "CWE-1000", 1),
    "CWE-1318": CWENode("CWE-1318", "Missing Support for Security Features in On-Chip Fabrics", "CWE-1000", 1),
    "CWE-1319": CWENode("CWE-1319", "Improper Protection against Electromagnetic EM Injection", "CWE-1000", 1),
    "CWE-1320": CWENode("CWE-1320", "Improper Protection for Out of Bounds Signal Level Alerts", "CWE-1000", 1),
    "CWE-1321": CWENode("CWE-1321", "Improperly Controlled Modification of Object Prototype Attributes", "CWE-1000", 1),
    "CWE-1322": CWENode("CWE-1322", "Use of Blocking Code in Single-threaded Non-blocking Context", "CWE-1000", 1),
    "CWE-1323": CWENode("CWE-1323", "Improper Management of Sensitive Trace Data", "CWE-200", 2),
    "CWE-1324": CWENode("CWE-1324", "Sensitive Information Accessible via Debug and Test Interfaces", "CWE-200", 2),
    "CWE-1325": CWENode("CWE-1325", "Improperly Controlled Sequential Memory Allocation", "CWE-400", 2),
    "CWE-1326": CWENode("CWE-1326", "Missing Immutable Root of Trust in Hardware", "CWE-1000", 1),
    "CWE-1327": CWENode("CWE-1327", "Binding to an Unrestricted IP Address", "CWE-1000", 1),
    "CWE-1328": CWENode("CWE-1328", "Security Version Number Mutable Older Than Chain of Trust", "CWE-1000", 1),
    "CWE-1329": CWENode("CWE-1329", "Missing Protection Against Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1330": CWENode("CWE-1330", "Remanent Data Readable after Fabric Reset", "CWE-200", 2),
    "CWE-1331": CWENode("CWE-1331", "Improper Isolation of Shared Resources in Network On Chip", "CWE-1000", 1),
    "CWE-1332": CWENode("CWE-1332", "Improper Handling of Faults that Lead to Instruction Skips", "CWE-1000", 1),
    "CWE-1333": CWENode("CWE-1333", "Inefficient Regular Expression Complexity", "CWE-1176", 2),
    "CWE-1334": CWENode("CWE-1334", "Unauthorized Error Injection Can Degrade Hardware Redundancy", "CWE-1000", 1),
    "CWE-1335": CWENode("CWE-1335", "Incorrect Bitwise Shift of Integer", "CWE-189", 2),
    "CWE-1336": CWENode("CWE-1336", "Improper Neutralization of Special Elements Used in a Template Engine", "CWE-1000", 1),
    "CWE-1338": CWENode("CWE-1338", "Improper Protections Against Hardware Overheating", "CWE-1000", 1),
    "CWE-1339": CWENode("CWE-1339", "Insufficient Precision or Accuracy of a Real Number", "CWE-189", 2),
    "CWE-1340": CWENode("CWE-1340", "CISQ Data Location Control", "CWE-1000", 1),
    "CWE-1341": CWENode("CWE-1341", "Multiple Releases of Same Resource or Handle", "CWE-404", 2),
    "CWE-1342": CWENode("CWE-1342", "Information Exposure Through Microarchitectural State After Transient Execution", "CWE-200", 2),
    "CWE-1351": CWENode("CWE-1351", "Improper Handling of Hardware Behavior in Exceptionally Cold Environments", "CWE-1000", 1),
    "CWE-1352": CWENode("CWE-1352", "Improper Handling of Hardware Behavior in Exceptionally Hot Environments", "CWE-1000", 1),
    "CWE-1353": CWENode("CWE-1353", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1354": CWENode("CWE-1354", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1355": CWENode("CWE-1355", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1356": CWENode("CWE-1356", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1357": CWENode("CWE-1357", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1380": CWENode("CWE-1380", "Improper Handling of Physical or Environmental Conditions", "CWE-1000", 1),
    "CWE-1381": CWENode("CWE-1381", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1382": CWENode("CWE-1382", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1383": CWENode("CWE-1383", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1384": CWENode("CWE-1384", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1385": CWENode("CWE-1385", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1386": CWENode("CWE-1386", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1387": CWENode("CWE-1387", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1388": CWENode("CWE-1388", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1389": CWENode("CWE-1389", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1390": CWENode("CWE-1390", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1391": CWENode("CWE-1391", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
    "CWE-1392": CWENode("CWE-1392", "Improper Handling of Hardware Reverse Engineering Using Integrated Circuit", "CWE-1000", 1),
}


class CWETaxonomy:
    """CWE taxonomy operations."""

    def __init__(self, taxonomy: dict[str, CWENode] | None = None):
        self.taxonomy = taxonomy or CWE_TAXONOMY
        self._build_children()

    def _build_children(self):
        """Build children lists from parent references."""
        for node in self.taxonomy.values():
            if node.parent_id and node.parent_id in self.taxonomy:
                parent = self.taxonomy[node.parent_id]
                if node.cwe_id not in parent.children:
                    parent.children.append(node.cwe_id)

    def get_node(self, cwe_id: str) -> CWENode | None:
        return self.taxonomy.get(cwe_id)

    def get_ancestors(self, cwe_id: str) -> list[str]:
        """Get all ancestors of a CWE node (from node to root)."""
        ancestors = []
        current = cwe_id
        while current:
            node = self.taxonomy.get(current)
            if not node:
                break
            ancestors.append(current)
            current = node.parent_id
        return ancestors

    def get_distance(self, cwe_a: str, cwe_b: str) -> int:
        """
        Get the shortest path distance between two CWE nodes.
        Returns -1 if no path exists.
        """
        if cwe_a == cwe_b:
            return 0

        ancestors_a = self.get_ancestors(cwe_a)
        ancestors_b = self.get_ancestors(cwe_b)

        # Find lowest common ancestor
        common = set(ancestors_a) & set(ancestors_b)
        if not common:
            return -1

        # Find the deepest common ancestor
        lca = None
        for a in ancestors_a:
            if a in common:
                lca = a
                break

        if lca is None:
            return -1

        # Distance = steps from a to lca + steps from b to lca
        dist_a = ancestors_a.index(lca)
        dist_b = ancestors_b.index(lca)

        return dist_a + dist_b

    def get_direction(self, predicted: str, actual: str) -> str:
        """
        Determine the direction of error in CWE hierarchy.
        Returns: "up" (more general), "down" (more specific), "same", "unrelated"
        """
        if predicted == actual:
            return "same"

        ancestors_actual = set(self.get_ancestors(actual))
        ancestors_predicted = set(self.get_ancestors(predicted))

        if predicted in ancestors_actual:
            return "up"  # Predicted is more general
        elif actual in ancestors_predicted:
            return "down"  # Predicted is more specific
        else:
            return "unrelated"

    def get_depth(self, cwe_id: str) -> int:
        """Get the depth of a CWE node in the hierarchy."""
        node = self.taxonomy.get(cwe_id)
        return node.depth if node else -1
