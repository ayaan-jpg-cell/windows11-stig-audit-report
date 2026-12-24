# IT Audit Report: Windows 11 Audit Logging and Account Lockout Controls (NIST SP 800-53)

**Prepared by:** Ayaan Sheikh · **Date:** December 24, 2026

## Executive summary

Four NIST SP 800-53 controls were tested, three from Audit and Accountability (AU) and one from Access Control (AC), on a Windows 11 workstation. **All 4 were not compliant at the start of the assessment.** All 4 were remediated during the assessment and retested as compliant.

The gaps meant the system was not recording failed logons against locked accounts or the use of powerful admin rights, its Application log could overwrite records too quickly, and accounts allowed 10 wrong passwords before locking. Each finding is rated **Medium**, matching its DISA CAT II severity. Residual risk after remediation is **Low**.

## Scope and objectives

- **System:** one Windows 11 workstation (Azure virtual machine, lab environment)
- **Assessment date:** December 24, 2026
- **Objective:** determine whether the system’s audit logging and account lockout configuration meets selected NIST SP 800-53 Rev. 5 controls
- **In scope:** AU-4 (Audit Log Storage Capacity), AU-12 (Audit Record Generation) and AC-7 (Unsuccessful Logon Attempts), as implemented by 4 DISA STIG checks
- **Out of scope:** log review and retention, log forwarding to a SIEM, and all other control families

## Criteria

- **NIST SP 800-53 Rev. 5**, Audit and Accountability (AU) and Access Control (AC) families: the control framework
- **DISA Microsoft Windows 11 STIG, V2R11:** the technical checks used to test each control. Each STIG check links to a NIST control through a Control Correlation Identifier (CCI).

| STIG ID | CCI | NIST SP 800-53 control |
| --- | --- | --- |
| WN11-AU-000500 | CCI-001849 | AU-4 Audit Log Storage Capacity |
| WN11-AU-000054 | CCI-000172 | AU-12 c. Audit Record Generation |
| WN11-AU-000115 | CCI-000172 | AU-12 c. Audit Record Generation |
| WN11-AC-000010 | CCI-000044 | AC-7 Unsuccessful Logon Attempts |

## Methodology

Testing followed the assessment methods in NIST SP 800-53A:

- **Examine:** reviewed each STIG’s Check and Fix requirements, the Local Group Policy configuration, and the registry.
- **Test:** ran `auditpol /get`, inspected registry values, and ran net accounts to see the actual configuration, then compared it to the requirement.
- **Interview:** not performed (lab system, no system owner).

For each non-compliant control, the fix was applied through Local Group Policy, `gpupdate /force` was run, and the control was retested with the same test.

## Summary of findings

| # | NIST control | STIG ID | Risk | Initial status | Final status |
| --- | --- | --- | --- | --- | --- |
| 1 | AU-4 | WN11-AU-000500 | Medium | Not compliant | Compliant |
| 2 | AU-12 c. | WN11-AU-000054 | Medium | Not compliant | Compliant |
| 3 | AU-12 c. | WN11-AU-000115 | Medium | Not compliant | Compliant |
| 4 | AC-7 | WN11-AC-000010 | Medium | Not compliant | Compliant |

## Finding 1: AU-4 Audit Log Storage Capacity (WN11-AU-000500)

| Field | Detail |
| --- | --- |
| **Control** | NIST SP 800-53 AU-4, Audit Log Storage Capacity (CCI-001849) |
| **Criteria** | The Application event log must be 32768 KB or greater. The registry value `MaxSize` at `HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application` must exist and be 32768 or more. |
| **Condition** | The `EventLog` policy key did not exist, so `MaxSize` was not set. The log was using the Windows default of 20 MB. |
| **Cause** | No Group Policy was configured for the Application log size. The system was running on default settings. |
| **Effect** | A small log fills quickly and overwrites older events, so audit evidence may be lost before it is reviewed. |
| **Risk rating** | Medium (DISA CAT II) |
| **Recommendation** | Set “Specify the maximum log file size (KB)” to Enabled at 32768 KB or more through Group Policy, and apply it to all workstations. |
| **Corrective action** | Configured the policy in gpedit.msc and ran `gpupdate /force`. The first retest showed the policy enabled but still at the 20480 KB default, which fails. Changed it to 32768 KB and reapplied. |
| **Retest result** | `MaxSize` = 0x00008000 (32768), REG\_DWORD. |
| **Status** | Closed: compliant |

### Evidence

**Figure 1.1:** STIG requirement for WN11-AU-000500.

![STIG requirement for WN11-AU-000500](screenshots/fig1-1.png)

**Figure 1.2:** Before: no `EventLog` key under `HKLM\SOFTWARE\Policies\Microsoft\Windows`.

![Registry before, no EventLog key](screenshots/fig1-2.png)

**Figure 1.3:** The policy location in the Local Group Policy Editor.

![Group Policy Event Log Service Application](screenshots/fig1-3.png)

**Figure 1.4:** Policy set to Enabled with a maximum size of 32768 KB.

![Policy enabled at 32768 KB](screenshots/fig1-4.png)

**Figure 1.5:** Policy applied with `gpupdate /force`.

![gpupdate force](screenshots/fig1-5.png)

**Figure 1.6:** After: `MaxSize` = 0x00008000 (32768).

![Registry after, MaxSize 32768](screenshots/fig1-6.png)

## Finding 2: AU-12 Audit Record Generation, Account Lockout (WN11-AU-000054)

| Field | Detail |
| --- | --- |
| **Control** | NIST SP 800-53 AU-12 c., Audit Record Generation (CCI-000172) |
| **Criteria** | Logon/Logoff > Account Lockout must be audited for Failure, tested with `AuditPol /get /category:*`. Depends on WN11-SO-000030 being enabled. |
| **Condition** | Account Lockout was audited for Success only. Failure was not audited. |
| **Cause** | Windows default audit policy. No Advanced Audit Policy was configured for this subcategory. |
| **Effect** | Repeated failed logons against locked accounts, a sign of password guessing or brute force, would not be recorded, leaving no evidence for investigation. |
| **Risk rating** | Medium (DISA CAT II) |
| **Recommendation** | Configure “Audit Account Lockout” with both Success and Failure through Group Policy, so the requirement is met without losing existing logging. |
| **Corrective action** | In gpedit.msc, Advanced Audit Policy Configuration > Logon/Logoff > “Audit Account Lockout,” selected Failure, and ran `gpupdate /force`. |
| **Retest result** | `auditpol /get /subcategory:"Account Lockout"` returned Failure. |
| **Status** | Closed: compliant |
| **Auditor note** | Configuring the subcategory replaced the previous Success setting instead of adding to it, so Success auditing was turned off. Success should be re-enabled alongside Failure. |

### Evidence

**Figure 2.1:** STIG requirement for WN11-AU-000054.

![STIG requirement for WN11-AU-000054](screenshots/fig2-1.png)

**Figure 2.2:** Before: auditpol shows Account Lockout set to Success only.

![auditpol before, Account Lockout Success](screenshots/fig2-2.png)

**Figure 2.3:** “Audit Account Lockout” in the Advanced Audit Policy, Logon/Logoff.

![Advanced Audit Policy Logon/Logoff](screenshots/fig2-3.png)

**Figure 2.4:** Failure selected in the policy.

![Audit Account Lockout, Failure selected](screenshots/fig2-4.png)

**Figure 2.5:** After: policy applied and auditpol shows Failure.

![auditpol after, Account Lockout Failure](screenshots/fig2-5.png)

## Finding 3: AU-12 Audit Record Generation, Sensitive Privilege Use (WN11-AU-000115)

| Field | Detail |
| --- | --- |
| **Control** | NIST SP 800-53 AU-12 c., Audit Record Generation (CCI-000172) |
| **Criteria** | Privilege Use > Sensitive Privilege Use must be audited for Success, tested with `AuditPol /get /category:*`. Depends on WN11-SO-000030 being enabled. |
| **Condition** | Sensitive Privilege Use was set to No Auditing, and the Group Policy setting was Not Configured. |
| **Cause** | Windows default audit policy. No Advanced Audit Policy was configured for this subcategory. |
| **Effect** | Use of powerful rights such as “Debug programs” and “Act as part of the operating system” would not be recorded. Attackers use these rights to read credentials from memory, so this activity could go undetected. |
| **Risk rating** | Medium (DISA CAT II) |
| **Recommendation** | Configure “Audit Sensitive Privilege Use” for Success through Group Policy on all workstations. |
| **Corrective action** | In gpedit.msc, Advanced Audit Policy Configuration > Privilege Use > “Audit Sensitive Privilege Use,” selected Success, and ran `gpupdate /force`. |
| **Retest result** | auditpol returned Success for Sensitive Privilege Use. |
| **Status** | Closed: compliant |

### Evidence

**Figure 3.1:** Before: auditpol shows Sensitive Privilege Use as No Auditing.

![auditpol before, Sensitive Privilege Use No Auditing](screenshots/fig3-1.png)

**Figure 3.2:** Before: “Audit Sensitive Privilege Use” is Not Configured in Group Policy.

![Audit Sensitive Privilege Use Not Configured](screenshots/fig3-2.png)

**Figure 3.3:** STIG requirement for WN11-AU-000115.

![STIG requirement for WN11-AU-000115](screenshots/fig3-3.png)

**Figure 3.4:** Success selected in the policy.

![Audit Sensitive Privilege Use, Success selected](screenshots/fig3-4.png)

**Figure 3.5:** After: auditpol shows Success.

![auditpol after, Sensitive Privilege Use Success](screenshots/fig3-5.png)

## Finding 4: AC-7 Unsuccessful Logon Attempts (WN11-AC-000010)

| Field | Detail |
| --- | --- |
| **Control** | NIST SP 800-53 AC-7, Unsuccessful Logon Attempts (CCI-000044) |
| **Criteria** | “Account lockout threshold” must be 3 or fewer invalid logon attempts. A value of 0 is also a finding, because 0 turns lockout off. |
| **Condition** | Account lockout threshold was 10 invalid logon attempts. |
| **Cause** | Windows default setting. No account lockout policy was configured. |
| **Effect** | An attacker gets 10 password guesses before the account locks, which makes brute-force and password-guessing attacks easier. |
| **Risk rating** | Medium (DISA CAT II) |
| **Recommendation** | Set the threshold to 3 through Group Policy. In a domain, set it in the domain password and lockout policy so it applies to every account. |
| **Corrective action** | In gpedit.msc, Computer Configuration > Windows Settings > Security Settings > Account Policies > Account Lockout Policy, set “Account lockout threshold” to 3 and ran `gpupdate /force`. |
| **Retest result** | `net accounts` shows Lockout threshold: 3. |
| **Status** | Closed: compliant |
| **Auditor note** | Findings 2 and 4 work together. AC-7 stops repeated guessing, and AU-12 (Finding 2) records it when someone keeps trying a locked account. |
| **Other observation (out of scope)** | `net accounts` also shows a minimum password length of 0 and no password history. These are likely findings under other STIG checks (for example WN11-AC-000035) and should be tested next. |

### Evidence

**Figure 4.1:** STIG requirement for WN11-AC-000010.

![STIG requirement for WN11-AC-000010](screenshots/fig4-1.png)

**Figure 4.2:** Before: `net accounts` shows a lockout threshold of 10.

![net accounts before, lockout threshold 10](screenshots/fig4-2.png)

**Figure 4.3:** Account lockout threshold set to 3 in Group Policy.

![Account lockout threshold set to 3](screenshots/fig4-3.png)

**Figure 4.4:** After: policy applied and `net accounts` shows a lockout threshold of 3.

![net accounts after, lockout threshold 3](screenshots/fig4-4.png)

## Conclusion and recommendations

All 4 tested controls were not compliant on the default Windows 11 configuration and are now compliant on this system. Because the root cause was missing configuration rather than a misconfiguration, other workstations built from the same image are likely to have the same gaps.

1. **Enforce these settings through a domain GPO** so every workstation gets them, not just this one, and a local change can’t drift away from the standard.
2. **Re-enable Success auditing for Account Lockout** (Finding 2) so both Success and Failure are recorded.
3. **Test WN11-SO-000030** (force audit policy subcategory settings). Findings 2 and 3 depend on it.
4. **Extend testing to the remaining AU checks**, including WN11-AU-000583, WN11-AU-000570 and WN11-AU-000575.
5. **Forward logs to a central SIEM.** This also makes local log size less critical.

## Lessons learned

- **Enabled doesn’t mean compliant.** In Finding 1 the policy was enabled at the wrong value. Always verify the actual setting against the criteria.
- **The check and the fix are in different places.** STIGs test the registry or auditpol, but the fix is made in Group Policy, which writes those settings. A manual registry edit can be overwritten at the next policy refresh.
- **A missing setting is a finding.** The criteria treat a value that doesn’t exist the same as a wrong value.
- **A fix shouldn’t remove existing controls.** Remediation should be checked for side effects, as in Finding 2.
