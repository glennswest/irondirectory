# Changelog

All notable changes to irondirectory are documented here. Format follows the
cross-project convention; the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### 2026-12-29
- **docs:** `docs/live-infrastructure.md` still said `crates/rpc` takes only
  unauthenticated RPC binds and has no `SamrSetInformationUser2` (#91). The
  "#20 next step" section now states what #20 and #53 built and names the
  run that checked it; its finished to-do list is gone.

### 2026-11-26
- **feat:** iron-bootstrap creates `ldap/<host>` and `host/<host>` service
  principals (#43). A domain it made had none, so a GSSAPI LDAP bind
  (`ldapsearch -Y GSSAPI`, SSSD) to it failed with
  KDC_ERR_S_PRINCIPAL_UNKNOWN unless someone ran `iron-kdc-ctl` by hand. New
  optional `IRON_BOOTSTRAP_SERVICE_HOSTS` (comma-separated host names,
  normalized and validated): each name gets both principals with random
  keys, create-only like `krbtgt`, at the DN `iron-kdc-ctl set-password`
  uses. irondirectory-operator passes the address Service's
  `<name>.<namespace>.svc` and `spec.address.hostname` (operator#8, #25).
  `test/bootstrap-service-principals-e2e.sh`.

### 2026-11-25
- **fix:** a subtree watch dropped all but the first event of each etcd
  `WatchResponse` (finding f7d57dd68673, #81). A response carries several
  events for a multi-key transaction or a backlog the watcher catches up on,
  and iron-gc's live replica reads through this helper, so it could miss
  entry changes until they changed again or the watch reconnected.
  `watch_subtree` now returns a `SubtreeWatch` that queues each response's
  events; `next_subtree_event`/`next_entry_change` hand out every one, in
  order. `test/watch-batch-e2e.sh`.
- **fix:** concurrent writes could leave stale secondary indexes (finding
  e925e45000f8, #80). `put_entry_indexed`/`delete_entry_indexed` read the old
  entry, then committed without checking it was still current: two writers
  that both read A and wrote B and C left the entry at C with B's index
  behind, and a delete racing a write removed a stale value's indexes, so
  principal/account lookups could return wrong or duplicate DNs. Every update
  and delete transaction is now guarded on the entry key's `mod_revision` (or
  its absence), and on a lost race the read and transaction are redone (up
  to 64 times, then `StoreError::Contended`). `test/index-race-e2e.sh`.

### 2026-11-24
- **fix:** the TGS, kpasswd and iron-ldap's GSSAPI acceptor read the
  Authenticator (and built the TGS-REP / AP-REP) in the *ticket's* enctype
  instead of the session key's (finding bf4c13fcebad, #79). A TGT whose
  session key differs in enctype from the ticket was refused ("failed to
  decrypt authenticator"). The AS issues one when the krbtgt lacks the
  client's pre-auth enctype, and a foreign KDC's cross-realm TGT often is one.
  Now the session key's own `keytype` is used, and an Authenticator whose
  etype is not it is refused. The GSSAPI context's enctype is the
  Authenticator subkey's when there is one. `test/session-enctype-e2e.sh`:
  impacket builds such tickets from the real keys and drives each path. Filed
  #89 (the session key's enctype is chosen from the service key, not the
  client's etype list).
- **feat:** the GSS-SPNEGO SASL bind (#88, for #20), which rootDSE had
  advertised since the macOS work without implementing it. It's what Windows'
  LDAP client and the join's `dNSHostName`/`servicePrincipalName` update bind
  with. SPNEGO (RFC 4178) around the existing Kerberos acceptor, Kerberos-first,
  in one round trip, with a `mechListMIC` (new `gssapi::wrap::get_mic`/
  `verify_mic`, RFC 4121 §4.2.6.1). The security layer comes from the GSS
  flags, as on AD; sign/seal over TLS is refused as AD does; NTLM and
  NTLM-first negotiations are refused. `test/ldap-gss-spnego-e2e.sh` checks it
  with Cyrus SASL/MIT SPNEGO (which verifies the MIC) and with impacket's own
  SPNEGO encoder (MIC and AP-REP recomputed independently, integrity layer).
- **feat:** `iron-dns-ctl dc <microdns-url> <domain> <forest> <domain-guid>
  <dc-host>` publishes the DC-locator SRV records (#87, for #20): the
  `_ldap._tcp.dc._msdcs`, site, PDC and domain-GUID names, `_kerberos.*` and
  `_kpasswd.*` (MS-ADTS 6.3.2.3, non-GC). Windows' DsGetDcName and Samba's
  locator look these up; the `_ldap._tcp`/`_kerberos` records `ldap` and
  `kerberos` publish are not enough. Record names are published lower-case:
  MicroDNS answered a mixed-case name only when stored lower-case.
  `test/dc-locator-dns-e2e.sh` (MicroDNS built from its repository, Samba's
  `net ads lookup` finding the DC by DNS alone).
- **fix:** iron-ldapd and iron-gcd buffered whatever length a client's BER
  header declared, with no deadline (finding 6bbcf7596b07, #78): one
  connection declaring 2 GiB and trickling bytes grew one buffer without end.
  An LDAP message is now capped at 10 MiB (AD's `MaxReceiveBuffer`) and a SASL
  security-layer buffer at that plus 1 KiB, refused from the header before the
  payload is buffered; the GSSAPI security-layer challenge advertises that
  receive size (it said 16 MiB). A frame that has started must arrive within
  120 s; an idle connection is kept. A BER length of more than 8 octets is
  too large instead of silently losing its high bits. `test/ldap-frame-limits-e2e.sh`
  failed as expected on the unfixed server and passes.
- **fix:** LDAP Add/Modify/ModDN could write the KDC's credential attributes
  (#75): any bind (anonymous too, #45) could add `krbPrincipalName:
  krbtgt/<REALM>@ANY.REALM` with a `krbKey` of its choice -- a cross-realm
  trust `tgs_exchange` accepts, so a forged TGT for any client -- or replace
  `krbtgt`'s or a user's `krbKey`, or rewrite `pwdLastSet`/`krbpwdhistory`
  around the password policy. iron-ldapd now refuses any Add (attributes or
  RDN), Modify or ModDN naming `krbKey`, `krbSalt`, `krbPwdHistory`,
  `netlogonNTOWF`, `krbPrincipalName` or `pwdLastSet` with
  `unwillingToPerform`, whoever is bound. One list, `iron_kdc::secret`
  (iron-rpc's `NTOWF_ATTR` comes from it). Password Modify, kpasswd,
  NetrServerPasswordSet2 and the operator tools are unchanged.
  `test/ldap-secret-write-e2e.sh` failed as expected at bb61e1c and passes.
- **feat:** the LDAP ping (#52, MS-ADTS 6.3.3), how Windows finds a DC
  before it joins (#20). iron-ldapd answers it on CLDAP (UDP, by default
  `IRON_LDAP_LISTEN`'s address; `IRON_LDAP_CLDAP_LISTEN`) and over TCP with a
  `NETLOGON_SAM_LOGON_RESPONSE_EX` built from its partition's registry record:
  flags (PDC, LDAP, DS, KDC, writable, closest; never GC or time server), the
  domain GUID, forest/domain/DC DNS names (`IRON_LDAP_DC_HOSTNAME`), NetBIOS
  names, `Default-First-Site-Name`, `DcSockAddr` for `_WITH_IP`
  (`IRON_LDAP_DC_ADDRESS`). `User`/`AAC` give opcode 23 or 25 (unknown,
  disabled, wrong type); a ping for another domain gets no entry. rootDSE's
  `dnsHostName`/`ldapServiceName` name the same DC. `test/cldap-ping-e2e.sh`.
- **feat:** a domain GUID on each domain's registry record
  (`Partition::domain_guid`, `iron_partition::Guid`): `iron-bootstrap` stores
  one (and fills it into an older record), `iron-config-ctl init-forest`/
  `create-child` generate one, `show` prints it. `init-forest` re-run on an
  existing root keeps its GUID and NetBIOS name (it dropped the NetBIOS name).
- **feat:** iron-rpcd's `LsarQueryInformationPolicy2` reports the domain GUID
  from `IRON_RPC_DOMAIN_GUID` (was always zero).
- **fix:** DN storage keys escape RDN delimiters (#77, finding
  0c66d8e55849). Each attribute type and normalized value in a tree key
  segment is percent-escaped (`%`, `/`, `+`, `=`, `,`, `\`), and
  `dn_from_tree_key` decodes segments directly (`Dn::from_reversed_components`)
  instead of re-parsing a comma join. Before, `cn=a/b` added a key path
  component, `cn=a\+sn=b` and `cn=a+sn=b` shared one key (one overwrote
  the other), and `cn=Doe\, Jane` came back from a scan as two RDNs. Keys
  of names without those characters are unchanged; an entry already stored
  under a name containing one of them is no longer found at its old key.
- **fix:** iron-rpcd's bind kept only the last presentation context it
  accepted and never checked the transfer syntax. Samba's rpcclient offers
  SAMR as NDR 2.0 (ctx 0) and NDR64 (ctx 1) plus a bind-time feature
  context, then calls on ctx 0, which was refused (`FAULT_UNK_IF`). Now
  only NDR 2.0 contexts are accepted (others: "proposed transfer syntaxes
  not supported"), every accepted context is kept, and an unknown interface
  is refused with the right reason (abstract syntax not supported) (#53).
- **fix:** test/rpc-pipe-e2e.sh: rocketsmbd is built as its own workspace;
  the SMB server has a name (`smb.<realm>`, with rpcclient sent to
  127.0.0.1 by `-I`), since Samba will not use Kerberos to `localhost`;
  a failed rpcclient call is repeated at `-d 5` into the failure log (#53).

### 2026-11-20
- **fix:** test/federation-scale-e2e.sh: the helper that adds each naming
  context's head was named `head`, shadowing coreutils `head` in Suite C
  (forest id "fCould") -- renamed `add_head` (#71).
- **feat:** iron-rpcd serves SAMR/LSARPC/NETLOGON over SMB named pipes (#53):
  `IRON_RPC_PIPE_SOCKET` is the Unix socket rocketsmbd's `[ipc] backend`
  forwards each `IPC$` pipe to, with a preamble naming the SMB session's
  user, its Kerberos PAC SIDs and its session key (rocketsmbd#83).
- **feat:** SAMR `SamrSetInformationUser2`/`SamrSetInformationUser` at level
  31 (`SAMPR_ENCRYPTED_PASSWORD_AES`, MS-SAMR 3.2.2.4: AES-256-CBC +
  HMAC-SHA-512 keyed from the SMB session key, checked against Windows
  Server 2022 trace vectors) for a Domain Admin over a pipe: NTOWF, Kerberos
  keys and the #70 policy as `NetrServerPasswordSet2`; PasswordExpired sets
  `pwdLastSet` 0. RC4 levels answer `STATUS_INVALID_INFO_CLASS` (D4). Over a
  pipe only a Domain Admin may `SamrCreateUser2InDomain`.
- **feat:** SAMR `SamrEnumerateDomainsInSamServer`; `SamrConnect5`
  advertises AES. `iron_crypto::aead::aes256_cbc_pkcs7`.
- **fix:** SAMR `SamrLookupDomainInSamServer`/`SamrOpenDomain` answered with
  this domain for any name or SID, and `SamrOpenUser` gave a handle for any
  RID; they now answer `STATUS_NO_SUCH_DOMAIN`/`STATUS_NO_SUCH_USER`.
  `SamrCreateUser2InDomain` honours `AccountType` (a `user` or a `computer`,
  with its `userAccountControl`, and `sAMAccountName`) and refuses an
  unknown one; iron-simulate sent 0x1 (`USER_ACCOUNT_DISABLED`) instead of
  `USER_WORKSTATION_TRUST_ACCOUNT` (0x80). iron-rpcd and iron-rpc-ctl index
  entries as the KDC does (`sAMAccountName`, `krbPrincipalName`, ...).
- **test:** `test/rpc-pipe-e2e.sh`: Samba `rpcclient` over a Kerberos SMB
  session to rocketsmbd (built from its repository), which forwards
  `\PIPE\samr` to iron-rpcd: create, AES password set + kinit,
  PasswordExpired, and the refusals (RC4 level, policy, non-admin).
- **fix:** an LDAP Add of an existing DN replaced the entry (its attributes,
  objectSid, Kerberos keys) instead of answering `entryAlreadyExists` (#71,
  RFC 4511 §4.7). Add now writes create-only, checks before a SID/RID is
  allocated, and needs the parent entry to exist (`noSuchObject`, matchedDN
  the nearest existing ancestor) unless the entry is a naming context's head.
- **test:** `test/ldap-rebind-moddn-e2e.sh` step 4: ldapadd of an existing
  entry and of the head exit 68 with the entry unchanged; an orphan exits 32
  with matchedDN. `test/federation-scale-e2e.sh` adds each partition's head
  before its entries (iron-config-ctl creates none).
- **feat:** domain password policy, as Active Directory's (#70): `minPwdLength`,
  `pwdHistoryLength`, `pwdProperties` (complexity), `minPwdAge` and
  `maxPwdAge` on the domain head, checked by one `iron_kdc::policy::check`
  in kpasswd, LDAP Password Modify and `NetrServerPasswordSet2`. History and
  minimum age apply to one's own change, not to an administrator's reset;
  machine accounts are held to the length only. kpasswd's SOFTERROR carries
  AD's 30-byte policy record (decoded by MIT kpasswd and impacket); LDAP
  answers `constraintViolation`. Every password set records `pwdLastSet` and
  `krbpwdhistory` (past keys with their salts, at most 24). An AS-REQ for a
  TGT with an expired password gets `KDC_ERR_KEY_EXPIRED`; a kadmin/changepw
  ticket is still issued so the password can be changed. Absent attributes
  are not enforced (the 8-character FIPS floor stays). `docs/PASSWORD-POLICY.md`.
- **test:** `test/password-policy-e2e.sh`: MIT kpasswd/kinit, impacket and
  ldappasswd against each rule, including kinit changing an expired password.
- **fix:** iron-kdcd's TGS accepted any ticket it could decrypt as a TGT
  (finding 366e637ff815, #73, critical): it looked up the key of whatever
  service the presented ticket named, so a service ticket (e.g. for
  `ldap/...`) bought tickets for every other service as its client. Only
  a `krbtgt/<our realm>` ticket is accepted now; any other is refused with
  `KRB_AP_ERR_NOT_US` before a key is looked up.
- **test:** `test/tgs-service-ticket-e2e.sh` (+ `tgs_service_ticket_impacket.py`):
  impacket presents alice's `ldap/127.0.0.1` service ticket as a TGT
  (refused), a real TGT still works (impacket and MIT kvno).
- **feat:** iron-ldapd checks GSSAPI channel bindings as Active Directory
  does (#65, owner decision). The RFC 4121 `Bnd` a client sends with a
  SASL/GSSAPI bind must match the RFC 5929 `tls-server-end-point` of the
  LDAPS/StartTLS connection, and is refused on plain LDAP, so a bind
  relayed through a TLS-terminating proxy fails. A bind without bindings is
  accepted (`IRON_LDAP_CHANNEL_BINDING=when-supported`, the default) or,
  with `always`, refused over TLS.
- **feat:** `iron_crypto::md5`, pure Rust and outside the FIPS context, a
  cited D4 exception like `md4`, used only for the `Bnd` checksum.
- **test:** `test/ldap-channel-binding-e2e.sh` (+ `tls_relay.py`,
  `ldap_cbind_impacket.py`): real `ldapwhoami -Y GSSAPI` with
  `SASL_CBINDING=tls-endpoint` over LDAPS and StartTLS, through a relay
  with another certificate (refused), plain LDAP with impacket-built
  tokens, and the `always` setting.

### 2026-11-19
- **docs:** live-infrastructure.md no longer quotes iron-ldap's old
  extended-operation refusal or calls the WhoAmI exop and Netlogon Schannel
  unbuilt; both have been built since (#69).
- **feat:** iron-ldapd re-binds on a connection with a SASL security layer
  in effect (#67), as RFC 4513 §5.2.1.4 and RFC 4422 §3.8 say: a failed,
  simple, anonymous or no-layer bind keeps the layer (a simple bind used to
  drop it, so the next request was read as plain BER); a GSSAPI re-bind that
  selects a layer replaces it after its response. The bind response no
  longer reuses an acceptor sequence number.
- **feat:** modify-DN moves a non-leaf entry with its descendants (#67).
- **fix:** modify-DN refuses a target DN that exists (`entryAlreadyExists`;
  it used to overwrite it), a missing `newSuperior` (`noSuchObject`), a
  `newSuperior` under the entry (`unwillingToPerform`) and moves across
  naming contexts (`affectsMultipleDSAs`).
- **test:** `test/ldap-rebind-moddn-e2e.sh` + `test/ldap_rebind_impacket.py`:
  five binds on one connection through confidentiality and integrity layers
  (impacket's Kerberos client), and subtree modDN with `ldapmodify`.
- **docs:** `docs/OPENSHIFT-LDAP-IDP.md` says what `ldapwhoami` gets now (Who
  am I answered; unknown extended operations `protocolError` naming the OID)
  instead of quoting the old refusal (#68), and names #45 for anonymous writes.
- **docs:** iron-ldap's GSSAPI module docs say what the code does: all three
  RFC 4752 security layers (the text still said "no security layer" only),
  and delegation declined (RFC 4121 §4.1.1.1). Channel binding (#65) waits on
  an owner decision: RFC 4121's `Bnd` is an MD5 hash, which D4 excludes.
  This removes the stub-sweep marker in `gssapi/mod.rs` (#66).
- **feat:** kpasswd refuses replays (RFC 4120 §3.2.3, #64): a new
  `iron-kdc::replay::ReplayCache` remembers each accepted Authenticator
  (SHA-256 of its ciphertext) for twice the clock skew; a request sent again
  gets AUTHERROR "request is a replay" and changes nothing. A KRB-PRIV
  timestamp outside the clock skew is refused too.
- **docs:** kpasswd's module docs state the password policy it enforces (8
  bytes minimum) instead of listing what it lacks; history/complexity is #70.
- **test:** `test/kpasswd-e2e.sh` step 5 captures impacket's request, changes
  the password since with MIT kpasswd, replays the captured bytes and checks
  the refusal and that kinit takes only the newest password.

### 2026-11-18
- **feat:** iron-ldapd implements the Cancel extended operation (RFC 3909,
  #63): `tooLate` for an operation already answered on the connection,
  `cannotCancel` for bind/StartTLS/abandon/cancel, `noSuchOperation`
  otherwise. rootDSE now publishes `supportedExtension` (StartTLS when TLS is
  configured, Who am I, Password Modify when FIPS is active, Cancel).
- **fix:** an unrecognized extended operation is answered `protocolError`
  "unsupported extended operation <OID>" (RFC 4511 §4.12) instead of
  "extended operations are not implemented yet" (#63).
- **fix:** Password Modify (RFC 3062) is refused to an anonymous connection
  (`insufficientAccessRights`); it let anyone reset any entry's Kerberos keys.
- **test:** `test/ldap-exop-e2e.sh`: StartTLS, Who am I, Password Modify and
  Cancel with real `ldapwhoami -ZZ`/`ldappasswd`/kinit and raw BER; unit
  tests for Cancel's result codes and its hand BER encoding.

### 2026-11-14
- **docs:** refreshed from the code since 2026-11-07: README status
  (kpasswd/464, Schannel + `NetrServerPasswordSet2`, USN attributes, #25
  registered live) and a known-gaps list (#45, #60, #61); CONFIGURATION
  known gaps; CLAUDE.md drops a duplicated #27 section, the stale
  "waiting on the owner (#20)" and "last session" notes. Filed #60 and #61
  earlier from the same review (secret attributes returned by search;
  in-memory secure channels).

### 2026-11-10
- **docs:** #25 status: `irondirectory` is in the live registry
  (golden-irondirectory-10c5f5f1433a); the remaining in-pod check is
  irondirectory-operator#1's live test, behind stormcos#922.
- **docs:** Fedora's `fips.so` is not a CMVP-certified module (#30):
  FIPS.md, ARCHITECTURE D4, CONFIGURATION, README, CLAUDE.md and the code
  comments that called it validated now say "the OS's FIPS provider:
  certified on RHEL/UBI, the same code uncertified on Fedora". D4 records
  FIPS mode vs. a certified boundary, and that the golden's `fips-base`
  moves to UBI (binaries built against UBI's glibc) when a certified
  boundary is required. FIPS.md records why the name misleads: Fedora 44's
  provider reports "Red Hat Enterprise Linux OpenSSL FIPS Provider".
  Earlier entries below that say the OS's "validated" `fips.so` meant
  Fedora's, so the same correction applies to them.
- **feat:** mTLS to fastetcd from every daemon and CLI (#26):
  `<PREFIX>_FASTETCD_CA`/`_CERT`/`_KEY` beside each
  `<PREFIX>_FASTETCD_ENDPOINT` (`iron_store::cluster_from_env`). All three
  with `https://`, or none with `http://`; anything else stops the binary.
  iron-bootstrap and iron-config-ctl persist the TLS paths with the
  partitions they create, so registry-loading daemons (iron-gcd) use them.
  `test/mtls-e2e.sh` runs bootstrap, iron-ldapd, iron-kdcd and iron-gcd
  against a `--client-cert-auth` fastetcd.
- **docs:** CLAUDE.md no longer holds `--client-cert-auth` back for
  fastetcd#6, which v0.8.1 fixed (#32); what keeps the daemons on
  plaintext is #26.
- **test:** `test/mtls-e2e.sh` (#32): throwaway certificates, a fastetcd
  with `--client-cert-auth`, and `mtls_spike`'s round trip plus a new
  negative test (a client without a certificate cannot write).
- **feat(ldap):** D2's USN (#28): rootDSE `highestCommittedUSN` is the
  store's current etcd revision (it was a fixed `1`); every entry carries
  `uSNCreated`/`uSNChanged` from its key's etcd revisions, computed on read,
  so `(uSNChanged>=N)` polling works. `test/usn-e2e.sh`.
- **docs:** ARCHITECTURE D2: USN as built; RFC 4533/persistent search (#59),
  DNS dynamic update and leases recorded as design intent, not built.
- **fix(ldap):** `userPassword` is never returned by a search (#58). It was
  left out of `*` but returned to any search that named it, anonymous
  included: every user's PBKDF2 hash for offline guessing. Found by
  `test/macos-ldap-e2e.sh` (the macOS RFC 2307 mapping names it).
- **docs:** `docs/MACOS-LDAP-KERBEROS.md`: the macOS light-path runbook
  (provisioning, Kerberos, the LDAPv3 plugin's RFC 2307 mappings, the checks)
  (#22). Filed #56: LDAP `userPassword` and Kerberos keys are separate.
- **test:** `test/macos-ldap-e2e.sh`: the lookups the LDAPv3 plugin makes,
  LDAP bind auth and kinit against real iron-ldapd/iron-kdcd (#22).
- **docs:** #25: stormcos#685 is fixed and `component stage irondirectory`
  built golden-irondirectory-8e3810032552 (Fedora 44 fips-base). The
  `test/golden-e2e.sh` header no longer says a production stage runs it
  (only stormcos's stage test harness does).
- **feat(rpc):** Netlogon secure channel as an RPC security provider
  (auth type 68, AES `NL_AUTH_SHA2_SIGNATURE`, `PKT_INTEGRITY` and
  `PKT_PRIVACY`) and `NetrServerPasswordSet2` (opnum 30): a computer sets
  its own password over its secure channel, which sets its NTOWF and its
  Kerberos keys (#20). PDUs carry a `sec_trailer` and auth value; secure
  channels are kept per computer name across connections.
- **fix(rpc):** Zerologon (CVE-2020-1472) mitigations: the server
  challenge is random (it was the client's with one byte flipped); a client
  challenge whose first five bytes are equal is refused;
  `NetrServerPasswordSet2` is refused outside a Schannel binding, and so
  is a password buffer whose length or confounder came through unencrypted.
- **test:** `test/netlogon-schannel-e2e.sh` checks it with impacket at both
  levels, verifies the server's response signatures independently, and
  `kinit`s with the new password.
- **feat(rpc):** `IRON_RPC_REALM` (default: the DNS domain upper-cased).
- **fix:** clippy 1.95 lints (`manual_ignore_case_cmp`, `useless_vec` in
  iron-kdc; `manual_repeat_n` in iron-ldap; `len_without_is_empty` in
  iron-gc): `cargo clippy --all-targets -- -D warnings` is clean again.
- **docs:** #25 status: stormcentral#1311 is fixed; the stage now fails in
  stormcos's recipe (build box Fedora 44, fips-base 43, stormcos#685). The
  work plan records it.

### 2026-11-07
- **docs:** #25 status: `component stage irondirectory` fails because its
  fastetcd input golden is mounted unreadable (stormcentral#1311); the work
  plan records it.

### 2026-11-08
- **fix(crypto):** `FipsContext` creation and freeing are serialised by a
  process-wide lock (#31). With no `OPENSSL_CONF`, the parallel iron-crypto
  tests died (SIGSEGV/SIGABRT, 3 of 20 runs) instead of failing with
  `FipsProviderNotActive`. The backtrace put the crash in OpenSSL's
  `ssl_module_init`, under `OSSL_LIB_CTX_load_config` on two threads at
  once. Fedora's system `openssl.cnf` has an `ssl_conf` section, and that
  module's state is global and unlocked. `FipsContext::new()` now calls
  `OSSL_LIB_CTX_load_config` itself.
- **test(crypto):** 16 threads × 25 contexts from a config with `ssl_conf`,
  with FIPS (`testdata/fips-sslconf.cnf`, all succeed) and without it
  (`testdata/nofips-sslconf.cnf`, all `FipsProviderNotActive`).

### 2026-11-07
- **test:** `test/federation-scale-e2e.sh`, the testable part of the D10
  federation matrix (#21). Suite A: one forest, `CHILDREN` (25) child
  domains, every second on a second fastetcd cluster, an iron-ldapd per
  child; the forest GC sees all of them, the root server refers to and
  `ldapsearch -C` chases into every child, and a live add/delete on each
  cluster reaches the GC within `STALE_MS`. Suite B: `FORESTS` (100)
  independent forests behind one `IRON_GC_FORESTS` GAL with a strict
  whitelist: convergence within `CONVERGE_S`, no `krb*` attribute crossing,
  a new entry in every forest and a sampled delete reaching the GAL within
  `STALE_MS`; prints the times measured.
  First run (build VM, 2026-11-07): GAL converged in 486 ms; add staleness
  max 204 ms over 100 forests; deletes max 118 ms.
- **docs:** ARCHITECTURE D10 says which deferred suites now run and that the
  rest is unbuilt capability, split out as #46 (transitive trust), #47
  (teardown/re-parenting) and #48 (OIDC brokering). Filed #45: iron-ldapd
  accepts writes from an anonymous bind.

### 2026-10-06
- **feat(ldap):** Substring, ordering (`>=`/`<=`), approx and extensible
  filters are evaluated (#27); all four used to be a silent false.
  - Evaluation follows RFC 4511's three-valued logic, so a NOT over an
    unknown matching rule matches nothing, not everything.
  - Ordering is numeric when both sides are integers (`uidNumber>=1000`
    no longer matches 900), else case-ignore string order. Approx is
    case-ignore equality.
  - Extensible matches support AD's bitwise AND/OR
    (`1.2.840.113556.1.4.803`/`.804`, what SSSD's AD provider sends) and
    caseIgnore/caseExact/integer/OID match. Any other rule is Undefined.
  - Equality now also ignores insignificant spaces. iron-gc shares the
    same code.
- **fix(ldap,gc):** The search size limit counts returned entries, and
  ends with `sizeLimitExceeded` when more match. It used to cut the
  candidate list before filtering, so matches past the first N entries
  were dropped and the search still said success.
- **test:** `test/ldap-filters-e2e.sh` runs each filter kind through real
  `ldapsearch` against iron-ldapd and iron-gcd.
- **feat(kdc):** kpasswd, RFC 3244 change/set password, on 464 UDP and TCP
  (`IRON_KDC_KPASSWD_LISTEN`, `off` disables it) (#20). This is what macOS
  `dsconfigad` uses to set the password of the computer account it created
  over LDAP, and what MIT `kpasswd` uses. Version 1 (change own) and 0xff80
  (set, with an optional target). A `kadmin/changepw` ticket is read with
  the krbtgt key, as in AD. Changing your own password needs an INITIAL
  ticket; setting another's needs RID 500 or Domain Admins (RID 512). A
  target with no Kerberos name yet is found by `sAMAccountName`. AS-REQ
  now honours `sname = kadmin/changepw` with a 5-minute ticket, and TGS-REQ
  issues one too.
- **fix(kdc):** AS tickets carry the real INITIAL and PRE-AUTHENT flag bits
  (9 and 10 of 32). `rasn-kerberos`'s `TicketFlags::initial()` set bit 0.
- **fix(ldap):** `iron-ldapd` indexes with the KDC's spec (now including
  `samaccountname`). A Kerberos key set over LDAP (RFC 3062) was never
  findable by the KDC, since `krbprincipalname` wasn't indexed.
- **test:** `test/kpasswd-e2e.sh`: real MIT `kpasswd` over UDP and TCP,
  plus impacket's set-password (0xff80) on a computer created with
  `ldapadd`. Every e2e script gives iron-kdcd a high kpasswd port.
- **fix(rpc):** A failed call said why (#24). Every handler failure used
  to come back as an unlogged `nca_unk_if`. Now an unknown opnum is
  `nca_op_rng_error` and an undecodable stub is `nca_s_fault_ndr`. A
  refused `NetrServerAuthenticate3` answers `STATUS_ACCESS_DENIED`, and a
  `SamrCreateUser2InDomain` store failure `STATUS_INTERNAL_DB_ERROR`; both
  log the reason. `SamrCreateUser2InDomain` is create-only: an existing
  account is `STATUS_USER_EXISTS`, not overwritten with a new SID.
- **fix(store):** Reads that fastetcd answers `UNAVAILABLE` (a linearizable
  read barrier that couldn't confirm quorum in time) are retried, up to 6
  times over about 1.5 s, as Go's clientv3 does (#24). Writes are not.
- **fix(simulate):** `iron-simulate` exits 1 when any join or login fails,
  checks `SamrCreateUser2InDomain`'s status, and reports an NTSTATUS
  failure as such, not as an RPC fault.
- **test:** `test/rpc-concurrency-e2e.sh` runs `iron-simulate join $COUNT`
  against a throwaway three-member fastetcd (`FASTETCD_VERSION`), with the
  daemons on one member and the harness on another (#24).
  `test/bootstrap-e2e.sh` finds its binaries under `CARGO_TARGET_DIR` (#33).
- **docs:** `IRON_KDC_CONFIG_*` is also what gives a ticket its PAC (the
  domain SID comes from the forest registry), not only referral tickets.
- **refactor(golden):** Removed `deploy/golden/build-root.sh` and
  `fastetcd.ref` (#25). Following the owner's decision, stormcos builds the
  golden as a clone of its `fips-base` golden plus the daemons, fastetcd from
  the fastetcd golden and `deploy/golden/fips.cnf` (stormcos#172). The script
  built its own root and fastetcd, so it had drifted from that model.
  `test/golden-e2e.sh` stays as the golden's acceptance test and is run by
  stormcos's stage build.
- **docs:** README, ARCHITECTURE and CONFIGURATION describe the
  fips-base clone and no longer call Fedora's `fips.so` validated (#30).

### 2026-09-28
- **feat(golden):** `deploy/golden/build-root.sh` assembles the
  `irondirectory` golden's root (#25). It is a Fedora root built with dnf
  (glibc + openssl-libs, so the FIPS provider is Fedora's `fips.so`;
  corrected 2026-11-10, #30: not a CMVP-certified build), with fastetcd, iron-ldapd, iron-kdcd, iron-kdc-ctl,
  iron-bootstrap and `/etc/irondirectory/fips.cnf`. It is rebuilt when the
  Fedora release changes. `test/golden-e2e.sh` runs the daemons inside it
  and checks ldapwhoami, kinit and a restart on the same data.
- **fix(test):** `bootstrap-e2e.sh`'s krb5.conf realm stanza is now on
  separate lines; MIT's parser did not find the KDC in the one-line form.
- **fix(build):** A plain `cargo test` now passes on the build box (#29).
  `.cargo/config.toml` points `OPENSSL_CONF` at the checked-in FIPS config
  for everything cargo runs (an existing `OPENSSL_CONF` wins); without it
  the `iron-crypto` tests crashed with SIGSEGV.
- **fix(test):** `iron-bootstrap`'s live test gives fastetcd 30 s instead of
  waiting for ever, so an unreachable endpoint fails the test rather than
  holding a build slot (#29).
- **docs(build):** `docs/build-timings/` holds dev's `--timings` reports:
  a clean `cargo build && cargo test` takes 31 s (#29).
### 2026-09-27
- **feat(bootstrap):** New `iron-bootstrap` (#25): idempotent first-boot
  provisioning for irondirectory-operator pods. Waits for fastetcd, then
  creates the forest registry (config/schema/root-domain records with realm,
  NetBIOS name and domain SID), the base entry, `krbtgt` (RID 502) and
  `administrator` (RID 500, LDAP password + Kerberos keys from a mounted
  Secret file) if missing, and stays resident. Settings in
  `docs/CONFIGURATION.md`.
- **feat(store):** `Store::create_entry`: create-only write in one etcd
  transaction guarded on the key's version being 0, so concurrent creators
  can't both win. `iron_config::create_partition` uses it.
- **feat(partition):** `Partition::netbios_name` (optional, AD's crossRef
  `nETBIOSName`). `generate_domain_sid` moved from `iron-config-ctl` into
  `iron_config`.
- **docs:** Third refresh pass against the code (still no code commits
  since 2026-09-20). `docs/ARCHITECTURE.md` D2 now shows partition-scoped
  keys (`/iron/<pid>/tree`, `/iron/<pid>/idx`) and marks what isn't built:
  substring/ordering/approx filters match nothing (#27), and there is no USN
  from `mod_revision`, persistent search/RFC 4533, DNS dynamic update or
  etcd leases (#28). README status now reads "Phases 0, 1 and 1.5 done,
  Phase 2 underway" and names the filter gap.
- **docs:** Second refresh pass against the code (no code commits since
  2026-09-20; `docs/CONFIGURATION.md` still matches every `IRON_*` setting,
  default and port in `crates/*/src/bin`). `docs/ARCHITECTURE.md` D4 said
  MD4 was "simply absent"; it now names the `iron_crypto::md4` NETLOGON
  NTOWF exception, matching the README. No new doc-vs-code gaps beyond the
  ones #20 (kpasswd, Schannel), #25 (Kubernetes) and #26 (fastetcd mTLS)
  already track.
- **docs:** New `docs/CONFIGURATION.md`, taken from the code: every
  binary's `IRON_*` settings with defaults (53 of 62 were undocumented),
  the port map (including the three daemons that default to `:8080`),
  FIPS start-up behaviour, and what ships as RPM/systemd versus
  build-only (`iron-rpcd`, `iron-rpc-ctl`, `iron-config-ctl`,
  `iron-simulate`). README, ARCHITECTURE and CLAUDE.md no longer promise
  fastetcd mTLS or a Kubernetes/Helm deployment that the code doesn't
  have. Both are now tracked: #26 (mTLS) and #25 (operator golden).
  The README's "no MD4" note now names the NETLOGON NTOWF exception.
- **docs:** Refresh pass against the code. No commits since 2026-09-20, so
  nothing new to document; fixed two older drifts instead. README's
  status line said `v0.22.0` (Cargo.toml is `0.23.0`), and CLAUDE.md's #20
  notes still blamed macOS client behaviour for the failing join. The
  actual last blocker is the unimplemented kpasswd/464 service.

### 2026-07-16
- **fix(ldap):** Make `sn` optional (not a MUST) on the `person`
  objectClass, matching Active Directory (only `cn` is required; AD makes
  `sn` a `mayContain`). macOS `dsconfigad` creates the computer account
  with objectClass `person` (via `computer`->`user`->
  `organizationalPerson`->`person`) but no surname; the RFC-2256-strict
  rule rejected the join's AddRequest with `ObjectClassViolation`. With
  this fixed, the computer-account creation now succeeds end to end over
  the confidential channel.
- **project:** Fully mapped the macOS join flow live and localized the
  final remaining blocker. With the UDP path clean and the schema fixed,
  `dsconfigad` now: binds with GSSAPI confidentiality, creates the
  computer object (LDAP Add, success), and requests a `kadmin/changepw`
  service ticket to set the machine password. It then talks the kpasswd
  protocol (RFC 3244 Set-Password) on **port 464**, which the KDC does
  not yet serve -- so the machine-password set fails and `dsconfigad`
  rolls back (deletes the account) and reports error 5103. Implementing
  the kpasswd/464 service is the last piece for #20. Also confirmed the
  earlier "intermittent" Kerberos failures were a macOS per-host UDP
  ICMP-unreachable negative cache caused by KDC restarts, not a server
  defect (see the testing gotcha in project CLAUDE.md).
- **fix(ldap):** Send the terminal SASL bind response in the clear
  (RFC 4752 §3.1). The negotiated security layer takes effect only on
  the *first octet following* the last authentication response, so the
  bindResponse that completes the handshake must not itself be wrapped;
  `handle_bind` flips state to `SecurityLayerActive` on that success, so
  it was being sealed and the client couldn't parse it. Found by packet-
  capturing a real macOS `dsconfigad` join (the sealed 74-byte response
  vs. the correct 14-byte plain one).
- **fix(ldap):** Increment the Wrap-token SND_SEQ (RFC 4121 §4.2.6.2)
  across successive acceptor tokens instead of hardcoding 0. Heimdal
  (macOS's GSS, and MIT krb5) treats a repeated sequence number as a
  replay and silently drops the token, so sealed search responses never
  reached the client (which timed out with LDAP `timeLimitExceeded`).
  The security-layer challenge is the acceptor's first wrap token
  (seq 0); `SecurityLayerActive` now carries an `AtomicU64` counter from
  1 that `send_response` advances per wrapped PDU.
- **test(ldap):** Validated both fixes end-to-end with a known-good
  client (MIT krb5 `ldapsearch -Y GSSAPI`): integrity (`SASL SSF: 1`)
  and confidentiality (`SASL SSF: 256`) security layers both install and
  a multi-entry subtree search returns correctly over the sealed
  channel (multiple sequential wrapped PDUs exercise the sequence
  counter). The GSSAPI SASL security layer is now correct against a
  standards-compliant client.
- **test(crypto):** Added `cross_ctx_repro.rs` -- encrypt with a fresh
  `FipsContext`, decrypt with a *different* shared one, under
  concurrency (the boundary the KDC's own self-tests never cross since
  they use one context). 6000+ operations, zero failures: definitively
  rules out `iron_crypto` as the source of #20/#23's intermittent
  Kerberos ticket-decrypt failures.
- **project:** With crypto ruled out and KDC store access already
  mutex-serialized (so KDC responses are deterministic per request), the
  remaining intermittent `_krb5_extract_ticket failed` seen from macOS
  `dsconfigad` is localized to UDP transport / Heimdal client behavior,
  not our server logic: it occurs only on UDP TGS exchanges (TCP is
  reliable), and a `dsconfigad`-specific behavior (opening then
  immediately cancelling the LDAP connection without binding) blocks the
  final join. Neither reproduces with the standards-compliant client
  above. Not a defect in the LDAP/GSSAPI or crypto implementation.

## [v0.23.0] — 2026-07-15

### 2026-07-15
- **fix(ldap):** rootDSE was missing `supportedSASLMechanisms`,
  `supportedCapabilities` (AD capability OID), and several standard
  AD-shaped attributes (`domainFunctionality`, `dnsHostName`,
  `serverName`, etc.) -- found live joining a real macOS client via
  `dsconfigad` (#20), which refuses to even attempt a bind against a
  server that doesn't advertise these.
- **feat(ldap):** Implemented RFC 3062 Password Modify extended
  operation (OID `1.3.6.1.4.1.4203.1.11.1`) -- this is how `dsconfigad`
  sets a newly joined computer account's Kerberos key, entirely over
  LDAP.
- **fix(kdc):** TGS-REP enc-part wasn't honoring the client's
  Authenticator subkey (RFC 4120 §5.5.1/§7.5.1): always encrypted with
  the TGT session key (usage 8) even when the client supplied a subkey,
  which macOS's Heimdal-based client always does -- produced a reply
  the client could never decrypt. Fixed in both the same-realm and
  cross-realm-referral code paths.
- **feat(ldap):** Implemented the GSSAPI SASL confidentiality
  (sealing) security layer (RFC 4121 §4.2.4) -- previously
  `gssapi::wrap` only ever offered integrity-only Wrap tokens, and the
  security-layer negotiation only advertised "no security layer" +
  "integrity", never "confidentiality". Found live (#20): macOS's
  `dsconfigad` accepts a bind offering only integrity, then fails the
  same way (`GSS_S_BAD_QOP`) the moment it tries to write the new
  computer account's Kerberos key, because that write specifically
  requires a sealed channel. Confidentiality reuses
  `kerberos::encrypt`/`decrypt` as the AEAD primitive per RFC 4121's
  spec (plaintext + token header as one encrypted unit); `wrap`/`unwrap`
  now take a `sealed` flag, and `unwrap` auto-detects sealed vs.
  integrity-only from the token's own header bit.
- **chore(crypto):** Added `fresh_ctx_repro.rs`, a companion to the
  existing `concurrent_repro.rs`, testing concurrent `FipsContext::new()`
  construction under load (as `as_exchange.rs`/`tgs_exchange.rs` now do
  per-request) -- 6000+ runs, 0 failures. Rules out `iron_crypto`
  concurrency as the cause of #20/#23's remaining intermittent
  "client fails to decrypt an otherwise server-side-self-consistent
  AS-REP/TGS-REP" flakiness; live KDC-log self-tests (encrypt then
  immediately re-decrypt the exact bytes sent) also always succeed.
  Current evidence points to client-side (`opendirectoryd`) timing/
  probing nondeterminism around which optional SPNs it requests before
  giving up, not a server-side defect -- not chased further this pass;
  effort is redirected to the bigger, confirmed gap below.
- **project:** #20's Windows half (a real `Add-Computer`/`netdom join`)
  has been blocked this whole issue on `iron-rpc` only supporting
  unauthenticated RPC binds -- `SamrSetInformationUser2`, which sets a
  computer account's password/Kerberos keys, needs an authenticated
  (NTLMSSP/Schannel) bind's session key to decrypt the wire-encrypted
  password material. Next: implement NTLMSSP/Schannel RPC binds.

## [v0.22.0] — 2026-07-14

### 2026-07-14 (post-v0.21.0)
- **feat(simulate):** New `iron-simulate` crate (#23, filed mid-session
  after a direct request for "an accurate simulation of windows server
  joining domain, and normal pc's joining domain, so we can do scale
  testing"): `iron-simulate join <count> [prefix]` / `login <count>
  <user> <pass>` drives N concurrent full realistic sequences --
  LSARPC -> SAMR -> harness-only secret provisioning -> NETLOGON ->
  Kerberos AS-REQ -> TGS-REQ -> PAC-buffer check -- reusing `iron-rpc`'s
  NDR/PDU primitives for the RPC client side.
- **feat(simulate):** New from-scratch Kerberos *client*
  (`krb_client.rs`) -- AS-REQ/AS-REP with PA-ENC-TIMESTAMP preauth,
  TGS-REQ/TGS-REP -- built on the same `rasn`/`rasn-kerberos`/
  `iron_crypto::kerberos` foundation `iron-kdc`'s server side uses;
  nothing in this workspace had spoken Kerberos as a client before.
- **fix(simulate):** Hardcoded `"sim"` placeholder partition id in the
  harness's direct-store connection was silently reading/writing a
  different etcd keyspace than `iron-rpcd`/`iron-kdcd` actually used.
- **fix(simulate):** Client-side NETLOGON encoder was missing the same
  NDR alignment pad #19 found server-side (padding only when the
  *next* field needs it, not unconditionally after every string).
- **fix(simulate):** `as_exchange`/`tgs_exchange` were passed
  `name@realm` instead of the bare name they expect, double-appending
  the realm and producing `KDC_ERR_C_PRINCIPAL_UNKNOWN`.
- **fix(simulate):** The real bug behind a long HMAC-mismatch chase --
  `simulate_join`/`simulate_login` were re-deriving the service
  principal's Kerberos key from its password + a *guessed* salt
  (`principal@realm`) to decrypt the service ticket, but
  `principal::set_password` always generates a fresh random salt
  unrelated to the principal name. Fixed by reading the service
  principal's stored key directly instead, mirroring how the KDC
  itself looks up a principal's key.
- **test(crypto):** New `iron_crypto::kerberos` regression tests for
  two real FIPS provider constraints found while chasing the above
  (PBKDF2 needs a password >= 8 bytes and a salt >= 16 bytes,
  regardless of enctype/digest family or FipsContext reuse) --
  confirmed non-issues for the actual bug, kept as guardrails.
- **finding:** A 25-concurrent-join scale run found real, not-yet-fixed
  concurrency bugs in `iron-rpc`/`iron-store` under load (intermittent
  RPC `FAULT_UNK_IF` faults and a store read-after-write race) --
  ~40% failure rate at concurrency 25, 0% at concurrency <= 5. Filed
  as #24.

## [v0.21.0] — 2026-07-14

### 2026-07-14 (post-v0.20.0)
- **feat(rpc):** New `iron-rpc` crate: a minimal MS-RPCE (DCE/RPC)
  server -- hand-rolled PDU framing (`bind`/`bind_ack`/`request`/
  `response`/`fault`) and NDR reader/writer, plus real handlers for
  LSARPC (`LsarOpenPolicy2`/`LsarQueryInformationPolicy2`/`LsarClose`),
  SAMR (`SamrConnect5`/`LookupDomainInSamServer`/`OpenDomain`/
  `LookupNamesInDomain`/`CreateUser2InDomain`/`OpenUser`/
  `QueryInformationUser2`/`CloseHandle`), and NETLOGON's secure-channel
  handshake (`NetrServerReqChallenge`/`NetrServerAuthenticate3`, AES-
  negotiated path). `SamrCreateUser2InDomain` writes a genuine DIT
  entry with a real allocated `objectSid` (#19).
- **feat(rpc):** New `iron-rpcd` binary: a standalone `ncacn_ip_tcp`
  listener for testing against real Samba `rpcclient`/`net rpc` and
  impacket-based clients, since real Windows `Add-Computer` needs
  `ncacn_np` (SMB named pipes) -- `rocketsmbd`'s territory, not this
  pass's scope.
- **feat(rpc):** New `iron-rpc-ctl set-computer-secret`: provisions a
  computer account's NTOWF directly, standing in for real
  `SamrSetInformationUser2` password-setting (which needs an
  authenticated NTLMSSP RPC bind's session key -- out of scope).
- **feat(crypto):** New `iron_crypto::md4` -- a narrow, explicitly
  cited D4 exception (pure Rust, zero `ossl`/FIPS-context involvement)
  for NTOWF (`NT hash = MD4(UTF-16LE(password))`), which MS-NRPC's
  Netlogon secure channel structurally requires even in its modern
  AES-negotiated form. New `iron_crypto::aead::aes128_cfb8_encrypt`
  keeps the HMAC-SHA256 session-key derivation and AES-CFB8 credential
  encryption downstream of NTOWF fully inside the FIPS boundary.
- **fix(rpc):** Found and fixed 5 real wire-format bugs live against
  independent clients: `SamrConnect5`'s `SAMPR_REVISION_INFO` response
  was missing its union tag/Revision fields; `SamrLookupNamesInDomain`'s
  request array was missing 2 of 3 NDR header words (conformant-
  *varying*, not plain conformant); `SamrQueryInformationUser2` claimed
  a response level far larger than its actual truncated body; MS-NRPC's
  `ComputerName`/`AccountName` are directly-embedded `WSTR` values, not
  `RPC_UNICODE_STRING` pointers; and NDR alignment padding is inserted
  only when the *next* field needs it, not unconditionally after every
  string.
- **docs:** SAMR/LSARPC/NETLOGON over DCE-RPC (#19, D6 Tier 2) verified
  end to end against a from-scratch Python harness built on impacket's
  own NDR/nrpc/samr/lsad modules, including an independently-recomputed
  NETLOGON session key and server credential proving the secure channel
  is cryptographically genuine. Real Windows `Add-Computer` still needs
  `ncacn_np`/SMB transport (rocketsmbd) and authenticated RPC bind
  (NTLMSSP) for real password-setting -- both explicitly out of scope,
  tracked for #20.

## [v0.20.0] — 2026-07-14

### 2026-07-14 (post-v0.19.0)
- **feat(kdc):** New `iron-kdc::pac` module: generates and embeds a
  signed MS-PAC (`AD-WIN2K-PAC` authorization-data, MS-KILE) in every
  AS-REP/TGS-REP ticket for a principal with a provisioned `objectSid`
  (#17) -- `KERB_VALIDATION_INFO` (hand-rolled NDR), `PAC_CLIENT_INFO`,
  and the server + KDC/privsvr signature buffers (#18).
- **feat(kdc):** New `"member"` secondary index (added to both
  `iron-kdc`'s and `iron-ldap`'s `IndexSpec`s) gives an efficient
  reverse lookup from a user DN to the `groupOfNames` entries that list
  it, populating the PAC's group SIDs.
- **refactor(store):** Moved the base64 binary-attribute storage
  convention (`objectSid`/`nTSecurityDescriptor`, #17) from
  `iron-ldap::security` into a new `iron-store::binary_attrs` so
  `iron-kdc` can read `objectSid` without depending on all of
  `iron-ldap` (which already depends on `iron-kdc` for GSSAPI, #7).
- **docs:** Kerberos PAC generation (#18) verified: a real generated
  PAC parsed byte-for-byte correctly by impacket's independent NDR
  decoder; both PAC signatures (including the RFC 8009 SHA-2 checksum
  path this project defaults to, which this impacket build's own
  checksum table doesn't support) independently re-verified via a
  from-scratch Python HMAC-SHA2 implementation, itself validated
  against RFC 8009 Appendix A's published test vectors before being
  trusted. No real Windows machine exists yet to validate PAC
  *acceptance* (tracked as #20); "verified" here means spec-conformant
  structure plus independently-recomputed-correct signatures.

## [v0.19.0] — 2026-07-14

### 2026-07-14 (post-v0.18.0)
- **feat(partition):** New `iron-partition::sid` module: a hand-rolled
  MS-DTYP §2.4.2 SID codec (`Sid::encode`/`decode`/`parse`, the
  deliberately mixed-endianness wire format -- 6-byte big-endian
  authority, little-endian sub-authorities). New
  `iron-partition::security_descriptor` module: MS-DTYP §2.4.6
  self-relative `SECURITY_DESCRIPTOR` builder/decoder --
  `default_descriptor` grants Domain Admins `GENERIC_ALL` and
  Authenticated Users `GENERIC_READ` via a 2-ACE DACL. `Partition`
  gained a `domain_sid` field, a `with_domain_sid` builder, and a new
  `Partition::schema(...)` constructor (`PartitionKind::Schema` already
  existed since #9 but nothing ever built one).
- **feat(store):** New `iron-store::ridpool` module: `allocate_rid`
  allocates sequential RIDs from `FIRST_ALLOCATABLE_RID` (1000) via a
  real etcd compare-and-swap retry loop, safe against a second
  independent process (not just in-process mutex serialization).
- **feat(ldap):** New `iron-ldap::security` module:
  `stamp_security_principal` auto-assigns an `objectSid` (allocated
  from the partition's RID pool) and a default `nTSecurityDescriptor`
  to any newly-added `user`/`computer`/`group` entry, exactly like a
  real DC does at object creation -- a no-op if the partition has no
  provisioned domain SID yet. Both attributes are binary (MS-DTYP) but
  `Entry`'s values are UTF-8-only, so they're stored as base64 text and
  decoded to raw bytes only at the wire-projection boundary. Added a
  `computer` object class to the built-in schema validator (#17).
- **feat(config):** `iron-config-ctl init-forest` now provisions a
  schema partition and generates a random domain SID
  (`S-1-5-21-a-b-c`, idempotent across re-runs); `create-child`
  generates one for every new child domain; new `set-domain-sid`
  command sets one explicitly.
- **fix(ldap):** rootDSE's `schemaNamingContext`/`configurationNamingContext`
  had never actually been reachable for any real multi-partition forest
  since #9 -- `handle_search` built rootDSE from `Store`'s own local
  single-partition routing registry instead of the loaded forest
  topology. Fixed by consulting `Referrals::topology` first, falling
  back to the local registry only when no topology is configured.
  Found live while verifying #17.
- **fix(ldap):** `stamp_security_principal` had the identical bug --
  it consulted `Store`'s local routing registry (`domain_sid` always
  `None`) instead of the loaded topology, so newly-stamped
  `objectSid`/`nTSecurityDescriptor` never appeared on any entry
  despite a real domain SID being provisioned. Fixed the same way.
- **docs:** MS schema objects/SID-RID allocation/`nTSecurityDescriptor`
  (#17, D6 Tier 2) verified live against a fresh forest on the shared
  fastetcd cluster; `objectSid`/`nTSecurityDescriptor` independently
  decoded and verified correct via a from-scratch Python MS-DTYP
  decoder. Real ~500-class Microsoft schema, `cn=subschema` publishing,
  and ACE-based authorization enforcement remain explicitly out of
  scope.

## [v0.18.0] — 2026-07-14

### 2026-07-14 (post-v0.17.0)
- **docs:** SPNEGO desktop→console SSO (#16, D7) -- no new code, reuses
  the Tier 1 KDC exactly as built. `docs/OPENSHIFT-SPNEGO-SSO.md`
  documents the OpenShift `RequestHeader` identity provider + external
  `mod_auth_gssapi` proxy pattern (the IdP itself is a header-trust
  mechanism with nothing of this project's own to test). Verified the
  piece that does depend on `iron-kdc`: real SPNEGO negotiation against
  a real `httpd` + `mod_auth_gssapi` using a `HTTP/<fqdn>@REALM` keytab
  exported via `iron-kdc-ctl export-keytab` (same mechanism #8
  established) -- a third, independently-implemented GSSAPI acceptor
  proven interoperable with `iron-kdc` (beyond `iron-ldap`'s own SASL/
  GSSAPI bind, #7, and `sshd`'s, #8). `curl` without credentials gets
  `401`; `kinit` + `curl --negotiate` completes a genuine SPNEGO
  exchange (confirmed via the response's `WWW-Authenticate: Negotiate`
  mutual-auth token) and gets `200 OK`, with Apache's own access log
  showing the correctly authenticated principal, not `-`; `kdestroy`
  then retrying falls back to `401`. Verified and destroyed on one
  disposable Fedora VM.

## [v0.17.0] — 2026-07-12

### 2026-07-12 (post-v0.16.0)
- **feat(oidc):** New `iron-oidc` crate: FIPS OAuth2/OpenID Connect
  authorization server (#15). Implements the authorization code grant
  (RFC 6749) plus OpenID Connect Core's ID token/userinfo layer over
  `axum`: discovery document, JWKS, `/authorize` (login form + code
  issuance), `/token` (code exchange for a signed ID token + access
  token), `/userinfo`. Authenticates against the same LDAP directory
  `iron-ldap` serves (`Store::lookup_by_index` + `get_entry` +
  `iron_crypto::pbkdf2::verify_password`), not a second user store.
- **feat(crypto):** New `iron_crypto::sign` module: ES256 (ECDSA P-256
  + SHA-256, RFC 7518 §3.4) signing/verification via `ossl`'s
  `EvpPkey`/`OsslSignature`, routed through the same FIPS provider as
  every other operation in the crate -- fills a real gap (zero prior
  asymmetric-signing capability). Hand-converts between OpenSSL's DER
  `ECDSA-Sig-Value` and JWS's fixed-size `R || S` encoding, since
  `ossl` has no built-in option to emit the JOSE form directly.
- JWT compact serialization (`crates/oidc/src/jwt.rs`) is hand-rolled
  on top of `iron_crypto::sign` rather than a JWT/JOSE crate --
  `jsonwebtoken`/`josekit` bundle their own non-FIPS signing
  implementations, which would break the FIPS guarantee end to end.
  `axum` and `base64` are both zero-net-new dependencies (already
  resolved transitively), promoted to direct rather than hand-rolling
  real HTTP routing/redirects across five endpoints.

Verified live end to end against a real seeded LDAP user: `curl`
walked the full authorization-code-grant sequence a real OIDC relying
party would (discovery + JWKS fetch, login form rendering with
request params preserved, correct-password redirect with a one-time
code, wrong-password re-render with an error, code exchange for
tokens, userinfo returning live-read claims). Also verified: an
unregistered `client_id`/mismatched `redirect_uri` gets a `400`, never
a redirect (open-redirect protection); replaying the same
authorization code a second time fails closed (`invalid_grant`); an
invalid bearer token is rejected at `/userinfo`. Most importantly, the
ID token's ES256 signature was independently verified using Python's
`cryptography` library against the published JWKS -- confirming
genuine spec-correctness, not just internal self-consistency; a
tampered signing input was confirmed to fail that same independent
verification. Single-forest, ephemeral (non-persisted) signing key,
in-memory-only authorization-code state, no built-in TLS termination
(D10) -- D9's cross-forest brokering hook is explicitly deferred.

## [v0.16.0] — 2026-07-10

### 2026-07-10 (post-v0.15.0)
- **feat(ldap):** Implement RFC 4532's WhoAmI extended operation --
  found live during #14's verification (`ldapwhoami` failed against
  `il1.g8.lo` with "extended operations are not implemented yet").
  Each connection now tracks its current RFC 4513 §3 authzId
  (`bound_identity`), updated on every terminal bind outcome (left
  untouched mid-SASL-negotiation): `"dn:<dn>"` for simple bind,
  `"u:<principal>"` for GSSAPI, empty for anonymous.
  `handle_bind`/`handle_sasl_bind` now return this alongside the
  `BindResponse`.

Verified live against a disposable local `iron-ldapd` (anonymous,
correct-password, and wrong-password cases all behave correctly), then
deployed via a rolling rpm upgrade to the real `il1`/`il2`/`il3.g8.lo`
fleet (previously stuck on a stale `0.5.0` package), each host
confirmed `active` and re-verified with `ldapwhoami` + a plain rootDSE
search before moving to the next.

## [v0.15.0] — 2026-07-10

### 2026-07-10 (post-v0.14.0)
- **docs:** OpenShift LDAP identity provider (#14, D7) -- no new code,
  Phase 1.5's "ship first" SSO surface. `docs/OPENSHIFT-LDAP-IDP.md`
  documents the `OAuth` CR `identityProviders[].ldap` configuration
  (RFC 2255 `url` syntax, attribute mapping, TLS options) and
  reproduces `oauth-server`'s exact search-then-bind authentication
  sequence with `ldapsearch` against real, already-deployed
  `il1.g8.lo`: an anonymous search finds a test `posixAccount`/
  `inetOrgPerson` entry by `uid`, a bind with the correct password
  succeeds, and a bind with the wrong password fails closed with
  `Invalid credentials`. Found this deployment has no
  `IRON_LDAP_TLS_CERT`/`_KEY` configured (an ops gap, not code --
  documented as the `ldaps://` alternative) and that `ldapwhoami`
  fails with "extended operations are not implemented yet" (RFC 4532's
  WhoAmI operation, unrelated to OpenShift's plain-bind flow, tracked
  separately, not a blocker for this issue).

## [v0.14.0] — 2026-07-10

### 2026-07-10 (post-v0.13.0)
- **feat(gc):** Federated GAL support -- multi-forest aggregation
  (#13). `iron-gcd` now accepts `IRON_GC_FORESTS` (a `;`-separated list
  of additional forests' config-partition coordinates, same `|`-delimited
  convention as `IRON_LDAP_REFERRALS`) alongside the existing
  single-forest trio, loading and merging every configured forest's
  `PartitionRegistry` and spawning a watch task for every domain
  partition found across all of them into one shared `Aggregate`. No
  library changes were needed (`aggregate`/`watch`/`session` in
  `iron-gc` were already forest-agnostic from #12) -- the whole feature
  is new bootstrap logic in `iron-gcd`. Two forests colliding on the
  same partition id fails the merge loudly at startup rather than
  silently dropping one forest's naming contexts.

Verified live with two independent forests (`g13a`/`g13b`): a
per-forest GC configured with the default (broad) attribute whitelist
shows an internal-only attribute (`uidnumber`); a federated GAL
configured via `IRON_GC_FORESTS` with a deliberately stricter whitelist
(`objectclass,cn,mail`) aggregates entries from *both* forests but
correctly omits that same attribute from all of them -- proving no
cross-boundary directory-content leakage, not merely that aggregation
works. With both daemons running throughout, a new entry added
directly to one forest's cluster appeared in the federated GAL's
search immediately, no restart -- confirming the watch-fed liveness
established in #12 holds across a forest boundary too. One process,
snapshot topology (D10) -- adding a whole new forest still requires a
restart to pick up; many-forest scale and staleness-bound proving
remain deferred.

## [v0.13.0] — 2026-07-10

### 2026-07-10 (post-v0.12.0)
- **feat(gc):** New `iron-gc` crate: watch-fed Global Catalog aggregator
  (#12), ports 3268/3269. Subscribes to every `Domain`-kind partition
  in a forest's persisted `PartitionRegistry` (#9, `IRON_GC_CONFIG_*`
  env vars) and, for each, spawns a task that connects directly to
  that partition's cluster and maintains a live in-memory partial
  replica (`aggregate::Aggregate`) fed by a real etcd watch stream --
  not a one-time snapshot. Watching starts before the initial
  bootstrap scan so a write racing the bootstrap is re-applied
  (idempotent) rather than permanently missed. Attribute projection
  (the "partial" in partial replica) happens at ingest time, per D9's
  "no directory-content leakage" language -- a conservative default
  whitelist (`objectclass, cn, uid, mail, displayname, sn, givenname,
  uidnumber, gidnumber`), tunable via `IRON_GC_ATTRIBUTES`. Serves
  anonymous bind + read-only search reusing `iron-ldap`'s wire framing,
  filter matching, TLS acceptor, and rootDSE builder rather than
  reimplementing them; no write surface (add/delete/modify/compare/
  modify-DN) at all. Same engine intended to power #13's cross-forest
  federated GAL.

Verified live against a fresh two-partition forest (`g12gc` parent +
`g12gc-emea` child): a real `ldapsearch` subtree search from the root
sees entries from both partitions in one response; scoping the search
to the child partition alone returns only its entry; rootDSE's
`namingContexts` lists all three partitions. With `iron-gcd` left
running throughout, a new entry added via `iron-kdc-ctl set-password`
appeared in a later search with no daemon restart, and deleting an
entry directly (`fastetcd-ctl del`) was reflected just as live --
proving the aggregator is genuinely watch-fed, not a snapshot. One
forest, one process (D10) -- multi-forest aggregation and
staleness-bound/scale proving are out of scope for this issue.

## [v0.12.0] — 2026-07-10

### 2026-07-10 (post-v0.11.0)
- **feat(kdc):** Cross-realm `krbtgt` keys + one-hop referral tickets
  (#11). `iron-kdc`'s TGS-REQ handler (`tgs_exchange::referral_tgs_rep`)
  checks a new `AppState::topology: Option<PartitionRegistry>` (the
  #9/#10 persisted registry, loaded via new `IRON_KDC_CONFIG_*` env
  vars) when the client's requested realm doesn't match this KDC's
  own, and returns a referral TGT for a directly-trusted (one-hop)
  realm instead of failing closed with `KDC_ERR_S_PRINCIPAL_UNKNOWN`
  (RFC 4120 §3.3.3). New `iron-kdc-ctl set-cross-realm-key <to-realm>
  <from-realm> <secret>` provisions the shared inter-realm key using a
  new `principal::set_shared_key` (deterministic salt, unlike
  `set_password`'s random one) so two independent per-realm
  invocations derive byte-identical keys. `Partition.kdc_url` +
  `iron-config-ctl set-kdc-url` mirror the existing `ldap_url` pattern.
- **fix(kdc):** `set-cross-realm-key`'s principal name can't be derived
  from `IRON_KDC_REALM` -- the "to" realm's own configured realm *is*
  the peer name from the other side, so the "identical command on both
  KDCs" the tool promises was structurally impossible with that
  design. Both realms are now explicit command-line arguments.
- **fix(kdc):** The fixed command's DN construction still collided
  with the "to" realm's own ordinary `krbtgt/<realm>@<realm>` entry
  (same primary/instance components, no realm suffix in the `cn`),
  found live while provisioning the two-realm test forest -- whichever
  principal was written second silently clobbered the other's key.
  Fixed by folding `from_realm` into the `cn`.
- **fix(kdc):** verified live: a plain `set_password`'s random salt
  cannot be used for a *shared* secret between two independent KDCs
  (two calls with the same password would derive two different keys)
  -- `set_shared_key`'s deterministic salt (the principal name itself)
  fixes this by construction, not discovered as a live bug but
  documented here since it's the reason `set_shared_key` exists at all
  rather than reusing `set_password`.

Verified live with two real, independent `iron-kdcd` instances (realms
`G11REF.LO` + `EMEA.G11REF.LO`, wired into one forest via
`iron-config-ctl create-child`) and real `krb5-workstation`
`kinit`/`kvno`: `KRB5_TRACE` confirms a genuine two-hop chase -- TGS-REQ
to the parent KDC returns a referral ticket
`krbtgt/EMEA.G11REF.LO@G11REF.LO` (visible in `klist`), then a second
TGS-REQ using that ticket against the child KDC (found via the test
client's `[capaths]`) returns the real service ticket. Multi-hop
transitive trust-path walking and shortcut trusts are out of scope
(D10) -- one hop only.

## [v0.11.0] — 2026-07-10

### 2026-07-10 (post-v0.10.0)
- **feat(ldap):** Cross-NC referral generation is now wired to the
  persisted forest topology (#10), not just a static hand-maintained
  list. `iron-ldapd` loads the forest's `PartitionRegistry` at startup
  when `IRON_LDAP_CONFIG_FASTETCD_ENDPOINT`/`IRON_LDAP_CONFIG_PARTITION_ID`/
  `IRON_LDAP_CONFIG_BASE_DN` are set (`AppState::topology`,
  `AppState::own_partition_id`), and consults it before the existing
  `IRON_LDAP_REFERRALS` static fallback. New `session::Referrals<'a>`
  bundles both sources plus this instance's own partition id for a
  single request.
- **fix(ldap):** Registry-driven referrals never actually fired for the
  primary use case they exist for -- a search/add/delete/modify/compare/
  modify-DN against a child domain's own base DN. Root cause: a child's
  base DN (e.g. `dc=emea,dc=g9demo,dc=lo`) is *structurally* nested
  under its parent's (`dc=g9demo,dc=lo`), so the parent's own
  single-partition `Store` always "successfully" resolves it as its own
  (returning "no such entry", not `StoreError::NoPartitionFor`) --
  meaning the existing *reactive* referral check
  (`referral_for`/`store_error_result`, keyed off `NoPartitionFor`) was
  structurally unreachable for this case. Fixed with a new *proactive*
  check (`session::proactive_referral`) consulting the registry before
  any local Store call, inserted into all six read/write handlers.
  Verified live against two real fastetcd-backed `iron-ldapd`
  instances (parent + child domain): `ldapsearch` without `-C` now
  returns `result: 10 Referral` + `ref: ldap://<child>/...` for both an
  exact-DN base-object search and a subtree search rooted at the
  child's own base DN; with `-C`, the client automatically chases to
  real data on the child server.
- **fix(config):** `iron-config-ctl init-forest`, re-run against an
  already-bootstrapped forest, silently reset the root partition's
  `subordinates` to empty -- discovered live while standing up #10's
  two-server test, wiping the link `create-child` had previously
  established. Fixed: `init_forest` now loads the existing registry
  first and preserves `subordinates` from the prior record. New
  `add-subordinate` subcommand repairs already-damaged data (used live
  to restore the affected forest).

## [v0.10.0] — 2026-07-10

### 2026-07-10 (post-v0.9.0)
- **feat(config):** New `iron-config` crate + `iron-config-ctl` (#9) --
  persists the `PartitionRegistry` in the forest configuration
  partition (one JSON-blob record per partition; `Partition` already
  round-trips via serde, so no new encode/decode logic needed). New
  `Partition::configuration()` constructor in `iron-partition`.
  `init-forest` bootstraps a brand-new forest (configuration partition
  + root domain); `create-child` registers a child domain under an
  existing parent and updates its `subordinates` list bidirectionally;
  `show` inspects the live registry. Verified end to end against the
  real shared fastetcd cluster: superior/subordinate links and
  auto-derived realm persisted and reloaded correctly across separate
  process invocations; duplicate-id rejection confirmed.
- **fix(deploy):** Root-cause fix for a real incident where a
  pattern-guessed `vm_id` collided with an unrelated, important VM and
  `terraform destroy` deleted it -- `terraform-modules` v0.3.0 moves
  the module's allowed vm_id range to 2000-2100 (disjoint from every
  existing VM) with pool-scoped API token ACL enforcement (previously a
  `root@pam` token with no ACL boundary at all); new
  `get-free-vmid.sh` (canonical copy in `terraform-modules`) queries
  live Proxmox state before any `vm_id` is written into a
  `terragrunt.hcl`, with a lock against concurrent callers. Also
  created dedicated, isolated Proxmox storages for this automation's
  test VM disks and cloud-init snippets (`test-lvm-thin`,
  `terraform-snippets`) rather than sharing `local-lvm`/`local` with
  hand-created/production content -- `Datastore.AllocateSpace` isn't
  scoped by content type, so a shared-storage grant is a residual risk
  even with the vm_id/pool guardrails in place.

## [v0.9.0] — 2026-07-08

### 2026-07-08 (post-v0.8.0)
- **feat(kdc):** `iron-kdc-ctl export-keytab <principal> <output-file>`
  (#8) -- exposes the existing keytab-write code (built for #5, never
  had a CLI command in front of it) so a service principal's key can be
  handed to another daemon without ever transmitting the plaintext
  password. Verified real cross-project interop on two disposable VMs:
  a `host/<fqdn>@REALM` keytab let a real `sshd` authenticate a login
  via GSSAPI SSO (confirmed `Accepted gssapi-with-mic` in sshd's log,
  not a silent publickey fallback); a `cifs/<fqdn>@REALM` keytab let a
  real `rocketsmbd` (sister project) accept a `mount -t cifs -o
  sec=krb5` session with md5-verified 64 MiB read/write -- the first
  verification of `iron-kdc`'s Kerberos implementation against a GSS
  acceptor that isn't `iron-ldap` itself or MIT krb5's client tools.
  macOS LDAP/krb5 bind carved out to a separate issue (#22), deferred
  rather than tested on a daily-driver Mac.

## [v0.8.0] — 2026-07-08

### 2026-07-08 (post-v0.7.0)
- **feat(ldap):** SASL/GSSAPI bind (#7) -- `iron-ldap` acts as a GSS-API
  acceptor for the Kerberos V5 mechanism (RFC 4121) inside LDAP's SASL
  bind (RFC 4513 §5.2, RFC 4752): new `gssapi` module (RFC 2743 §3.1
  token framing, AP-REQ/AP-REP handling reusing `iron-kdc`'s own
  Kerberos crypto/message types, RFC 4121 §4.2.6.2 Wrap tokens for the
  security-layer negotiation), plus per-connection `SaslState` in
  `session.rs` tracking the multi-message handshake. Verified against a
  real `ldapsearch -Y GSSAPI` and a full SSSD stack (`id_provider=ldap`
  + `auth_provider=krb5`) on a disposable Fedora VM -- `getent`/`id`/`su`
  all working end to end, `su` obtaining a genuine cached TGT. Found and
  fixed three live interop bugs: an AP-REQ subkey wrongly substituted
  for the AP-REP's own (always ticket-session-key) encryption key; the
  AP-REP not echoing the client's own ctime/cusec (the actual proof of
  mutual auth); and two SSSD-specific config gaps (DNS resolver
  workaround, `ldap_id_use_start_tls = false`). Deliberately out of
  scope: channel binding, delegation, integrity/confidentiality
  security layers for LDAP traffic (StartTLS/LDAPS covers that).

## [v0.7.0] — 2026-07-08

### 2026-07-08 (post-v0.6.0)
- **feat(dns):** New `iron-dns` crate + `iron-dns-ctl` CLI (#6) --
  publishes `_ldap._tcp`/`_kerberos._udp`/`_kerberos._tcp` SRV
  autodiscovery records into MicroDNS's REST API (not a DNS server or
  protocol implementation of our own). Verified with real tools:
  `dig` against `_ldap._tcp.g8.lo` resolves the live il1/il2/il3
  deployment; a real `kinit` with `dns_lookup_kdc=true` and no explicit
  `kdc=` line discovered a throwaway KDC purely via the published
  `_kerberos._udp`/`_tcp.g8.lo` SRV records and obtained a genuine TGT.

## [v0.6.0] — 2026-07-08

### 2026-07-08
- **feat(crypto):** Kerberos 5 AES key derivation + encryption
  (`iron_crypto::kerberos`, #5) -- n-fold (RFC 3961), RFC 3962
  (aes128/256-cts-hmac-sha1-96) and RFC 8009
  (aes128/256-cts-hmac-sha{256,384}) enctypes, verified byte-exact
  against both RFCs' published test vectors. Found and documented two
  more FIPS PBKDF2 constraints along the way: minimum iteration count
  (1000) and minimum salt length (16 bytes) -- the latter is why
  `iron-kdc` always sends an explicit salt via PA-ETYPE-INFO2 rather
  than relying on a client-computed default.
- **feat(kdc):** New `iron-kdc` crate (#5) -- a from-scratch Kerberos 5
  KDC over `rasn-kerberos` (MIT/Apache-2.0, same org as `rasn-ldap`;
  every existing Rust Kerberos crypto/keytab crate is AGPL-3.0 and
  doesn't reach RFC 8009 anyway). AS-REQ/AS-REP with PA-ENC-TIMESTAMP
  pre-auth, TGS-REQ/TGS-REP for service tickets, hand-rolled MIT keytab
  I/O (verified bidirectionally against real `klist -k`/`ktutil`),
  `iron-kdcd` daemon + `iron-kdc-ctl` admin CLI, systemd unit.
  Cross-realm ticket decryption uses the presented ticket's own
  issuer (not always this realm's krbtgt), the structural piece
  referral chaining needs -- model-correct per D8, not live-tested
  beyond one realm (D10, no second realm/partition deployed yet).
  **Verified against real MIT krb5 tools** (`kinit`, `kvno`, `klist`):
  obtained a real TGT and a real service ticket end-to-end. Two real
  interop bugs found and fixed via live `kinit` + `gdb` + reading the
  actual krb5 1.22.2 source: PA-ETYPE-INFO2 must be one PaData
  covering every enctype (not one per enctype), and
  KDC_ERR_PREAUTH_REQUIRED's method-data needs a bare PA-ENC-TIMESTAMP
  marker entry alongside PA-ETYPE-INFO2 or the client never attempts
  the mechanism at all.

## [v0.5.0] — 2026-07-07

### 2026-07-07 (post-v0.4.0)
- **feat(ldap):** rootDSE now exposes the AD-shaped naming context
  attributes called for in #4's acceptance criteria --
  `defaultNamingContext`, `configurationNamingContext`,
  `schemaNamingContext`, `rootDomainNamingContext` -- alongside the
  existing `namingContexts`. New `PartitionRegistry::root_domain_partition`
  (the forest's `Domain`-kind partition with no superior).

## [v0.4.0] — 2026-07-07

### 2026-07-07 (post-v0.3.0)
- **feat(deploy):** Rolled the live il1/il2/il3 redundant deployment to
  v0.3.0 and enabled authenticated bind there: each node now has
  `/etc/iron-ldapd/fips.cnf` (activates the FIPS provider) and
  `OPENSSL_CONF` pointing at it. Verified authenticated bind (correct and
  wrong password) through the live `ldap.g8.lo` LB. Updated the Terraform
  cloud-init template to write this from boot for future VM recreates.
- **feat(ldap):** Modify-DN (leaf entries; refuses non-leaf moves with
  `NotAllowedOnNonLeaf`), StartTLS (new `Conn<S>` enum for in-place
  plaintext→TLS upgrade), cross-NC referrals (`IRON_LDAP_REFERRALS`),
  and built-in AD-shaped + RFC 2307 posix schema validation on add/modify
  (`ObjectClassViolation` on a missing MUST attribute). All verified with
  real `ldapmodrdn`/`ldapsearch -ZZ`/`ldapadd` against a live instance.

## [v0.3.0] — 2026-07-07

### 2026-07-07
- **feat(deploy):** LDAP redundancy: 3 dedicated VMs (il1/il2/il3.g8.lo),
  Terraform-provisioned (`deploy/terragrunt/ldap/`, mirrors the etcd
  unit), each running `iron-ldapd` independently against the shared
  fastetcd cluster (`etcd.g8.lo`) — no coordination between replicas,
  iron-ldap is stateless. Single endpoint `ldap.g8.lo:389` via a
  MicroDNS health-checked LB (`deploy/dns/ldap-lb.sh`) probing
  `iron-ldapd`'s real `/health`. Verified real `ldapsearch` against the
  LB name and each node; stopped one node's service and confirmed
  queries via the LB name kept succeeding, then restarted it.
- **chore:** Made the irondirectory repo **public** (matching fastetcd/
  rocketsmbd), resolving the RPM-distribution gap above — cloud-init's
  `dnf install <github release url>` needs anonymous access to the
  release asset, which a private repo doesn't allow. Scanned full git
  history for secrets first (clean: only placeholder token strings, no
  real credentials or private keys). Confirmed the release RPM is now
  fetchable anonymously.

## [v0.2.0] — 2026-07-07
- **feat(ldap):** `iron-ldapd` is now a real deployable daemon, not just a
  spike binary: env-var config (`IRON_LDAP_*`, systemd `EnvironmentFile=`-
  friendly), a real HTTP `/health` on a separate port (does an actual
  fastetcd `Status` RPC via `Store::ping`, not just TCP liveness), RPM
  packaging (`cargo-generate-rpm`) + a systemd unit. Deliberately
  glibc-linked with system libssl dynamically linked (not fastetcd's
  musl-static pattern) — D4's FIPS posture needs the OS's validated
  `fips.so`, which a vendored/static OpenSSL would defeat; confirmed the
  generated RPM correctly declares `libssl.so.3`/`libcrypto.so.3` as
  runtime deps. Verified installed via `dnf install`: creates the
  `iron-ldapd` system user, binds privileged port 389 as non-root via
  `CAP_NET_BIND_SERVICE`, and answers real `ldapsearch` — all under
  systemd.
- **fix(store):** Fixed a real concurrency bug found while wiring up
  `iron-ldapd`'s multiple listeners (plaintext/LDAPS/health): awaiting
  them in a sequential `for` loop blocked forever on the first one, since
  each is an infinite accept loop. `futures::join_all` runs them
  concurrently instead.

### 2026-07-06
- **fix(deploy):** Rolling-upgraded the live dm1/dm2/dm3 cluster from
  fastetcd v0.8.0 to **v0.8.1**, which fixes fastetcd#6 (the bug found
  while validating `iron-store`'s mTLS path: `--client-cert-auth` had no
  env binding, so `ETCD_CLIENT_CERT_AUTH` was silently ignored and never
  enforced). Verified: all three nodes healthy post-upgrade, writes via
  every node still commit/replicate. Pinned
  `deploy/terragrunt/etcd/terragrunt.hcl` to v0.8.1. TLS itself remains
  off on the live cluster for now.
- **feat(ldap):** LDAPS for `iron-ldap` (part of #4, still open). Uses the
  plain `openssl` crate (rust-openssl's full libssl bindings) — not
  `ossl`/kryoptic, which only binds libcrypto's EVP APIs and has no TLS
  state machine. Dynamically links system libssl, so it resolves through
  the same OS-validated `fips.so` as `iron-crypto` whenever
  `OPENSSL_CONF` activates it. Verified live under a FIPS-only provider
  set (base+fips, no default): real `ldapsearch -H ldaps://` round-trips.
  Found and fixed a real gap along the way — OpenSSL 3.5's default TLS
  1.3 group list offers a hybrid PQC group (`X25519MLKEM768`) first, and
  the FIPS provider implements X25519/X448 (confirmed via `openssl list
  -key-exchange-algorithms`) without that meaning they're on the CMVP
  certificate's *approved* list (X25519 isn't a NIST SP 800-56A curve).
  `build_acceptor` now pins `set_groups_list("P-256:P-384:P-521")`;
  confirmed the handshake negotiates `ECDH, prime256v1` with
  `TLS_AES_256_GCM_SHA384` — unambiguous.
- **feat(ldap):** First vertical slice of roadmap #4 (still open —
  substantial scope remains). `crates/ldap` (`iron-ldap`): LDAP v3 over
  `iron-store`, built on `rasn`/`rasn-ldap` (RFC 4511 ASN.1 types + BER
  codec) rather than hand-rolled BER — only the message framing (tag+
  length header) is hand-written. Implemented: rootDSE (`namingContexts`
  from the `PartitionRegistry`), anonymous simple bind, search (base/
  one/subtree scope; present/equality/and/or/not filters), add, delete.
  Every unimplemented op (modify, compare, modify-DN, extended) now
  returns a defined error response instead of being silently dropped —
  found via `ldapwhoami` (sends an Extended WhoAmI request) hanging
  forever before that fix. Verified end-to-end against the live cluster
  with **real `openldap-clients`**: `ldapsearch` (rootDSE, base/one-level/
  subtree with an equality filter and attribute selection), `ldapadd`,
  `ldapdelete` — all pass, via the throwaway `iron-ldapd` binary (not the
  production entry point). `iron-store` gained `Store::scan_subtree` and
  `entry::dn_from_tree_key` to support this. Bumped workspace
  `rust-version` 1.82 → 1.85 (`rasn`/`rasn-ldap` use edition 2024).
  Remaining #4 scope: authenticated bind, modify/compare/modify-DN/
  extended ops, cross-NC referrals, AD-shaped schema + RFC 2307 posix
  attrs, LDAPS/StartTLS via `iron-crypto`'s FIPS provider.
- **feat(store):** Closed roadmap #3 — the real DIT layer on top of #2's
  connection harness. `model::Entry` (multi-valued attribute map,
  JSON-serialized). `index::{put_entry_indexed, delete_entry_indexed,
  lookup_by_index}`: secondary indexes at `/iron/<pid>/idx/...` kept
  consistent with the entry tree via one etcd `Txn` per write, so a stale
  index entry from a changed attribute value is removed atomically, not
  left dangling. `store::Store`: the multi-cluster connection registry
  (invariant #4) — resolves a DN to its partition via `PartitionRegistry`
  and holds one connected client per partition's cluster, so callers work
  directly on DNs. `entry::next_entry_change` decodes watch `Put` events
  into `Entry` rather than raw bytes. Verified against the live dm1/dm2/dm3
  cluster: put/get/delete roundtrip, index tracks an attribute value
  change (old index entry removed, new one present), typed watch decode —
  all pass (`tests/indexed_entries.rs`, `--ignored`).
- **feat(store):** Closed roadmap #2 — `crates/store` (`iron-store`):
  `connect()` turns a `ClusterRef` into a live `etcd_client::Client`
  (plaintext or mTLS), plus partition-scoped `put_entry`/`get_entry`/
  `scan_subtree`/`watch_subtree` on `iron_partition`'s key encoding.
  Plaintext path verified against the live dm1/dm2/dm3 cluster
  (`etcd.g8.lo:2379`): put/get roundtrip, subtree scan, and watch all pass.
  mTLS path verified against a throwaway single-node fastetcd instance —
  `iron-store`'s client-identity handling is correct, but this surfaced a
  real bug: fastetcd's `--client-cert-auth` doesn't actually require a
  client certificate (a `put` succeeds with no client cert presented at
  all, on both the gRPC KV path and `/health`). Filed upstream as
  fastetcd#6; the live cluster stays plaintext until that lands. Bumped
  `etcd-client` 0.14 → 0.19 (latest stable, `tls` feature enabled).
- **feat(crypto):** Closed roadmap #1 — validated the `ossl` crate against
  the target platform's real FIPS provider. Added `crates/crypto`
  (`iron-crypto`): digest (SHA-256/384/512), HMAC (SHA-256/512), and
  AES-256-GCM AEAD, all through `ossl` dynamically linked against system
  OpenSSL. Key finding: `ossl`'s own `fips` cargo feature is a dead end on
  this platform (requires OpenSSL >= 4.0, vendors a non-CMVP-validated test
  build) — real compliance comes from the OS's already-validated `fips.so`,
  loaded via standard OpenSSL provider config. `FipsContext::new()` checks
  `OSSL_PROVIDER_available` and fails closed if the fips provider isn't
  active, rather than silently running unvalidated crypto. Also found and
  worked around a memory-safety bug in `ossl` 1.5.2's
  `load_configuration_file` (non-NUL-terminated pointer passed to a C API).
  Full writeup: `docs/FIPS.md`. Verified with 7 passing known-answer/
  roundtrip tests on dev.g8.lo.
- **fix(deploy):** Rolling-upgraded the live dm1/dm2/dm3 cluster from fastetcd
  v0.6.0 to **v0.8.0** (followers first, leader last; `dnf install <rpm url>`,
  each node's postun `try-restart` picks up the new binary — no downtime, no
  data loss). Verified the two upstream fixes against the real cluster: a
  `put` via every node (leader or follower) now commits and replicates
  (fastetcd#4), and `GET :2379/health` returns 200 from all three
  (fastetcd#5).
- **fix(deploy):** `etcd.g8.lo` LB probe switched back **`tcp` → `http
  :2379/health`** now that fastetcd serves it; MicroDNS LB monitor reports
  `healthy: 3/3`.
- **chore:** Pinned `deploy/terragrunt/etcd/terragrunt.hcl`'s
  `fastetcd_version`/`fastetcd_rpm_url` to v0.8.0 so a future node recreate
  doesn't regress to the broken v0.6.0. Unblocks issue #2 (iron-store ↔
  fastetcd connection harness).

### 2026-07-01
- **feat(deploy):** Backend is now **fastetcd v0.6.0** (the system under test),
  not upstream etcd. Terragrunt recreates dm1/dm2/dm3 and cloud-init installs the
  **released fastetcd RPM** via `dnf` (no hand-build, no container nesting); the
  RPM's `fastetcd.service` reads `/etc/fastetcd/fastetcd.conf` with etcd-compatible
  `ETCD_*` env. 3-node Raft cluster formed; reads/health OK.
- **fix(deploy):** `etcd.g8.lo` LB probe switched `http` → **`tcp :2379`**
  (fastetcd has no HTTP `/health` — fastetcd#5); LB 3/3 healthy. Removed the bash
  `deploy/proxmox/ironetcd.sh` bootstrap (it installed *upstream etcd* — a footgun
  now that Terragrunt + the fastetcd RPM is the tool).
- **chore:** Filed dogfooding findings upstream — **fastetcd#4** (multi-node
  client writes fail: leader forwarding addr empty — BLOCKER for iron-store
  writes) and **fastetcd#5** (no HTTP `/health`). Created 20 roadmap issues on
  the irondirectory repo (Phase 0/1/1.5/2 + deferred D10), `roadmap` label.

### 2026-06-30
- **feat(deploy):** Single health-checked endpoint **`etcd.g8.lo:2379`** for the
  backend — 3 MicroDNS A records (.41/.42/.43), each with an etcd `http
  :2379/health` health_check; reproducible via `deploy/dns/etcd-lb.sh`. After the
  g8 MicroDNS LB monitor was enabled (mkube-generated config), **verified
  end-to-end failover**: stopping etcd on dm3 dropped .43 from resolution within
  ~3 probe cycles (service stayed up), and restarting it auto-rejoined — last-
  alive failsafe guarantees the name never returns NODATA. iron-store will use
  this single endpoint. Recorded the live backend in CLAUDE.md.

### 2026-06-29
- **feat(deploy):** Stood up irondirectory's dedicated etcd backend (D1) — 3
  Fedora 43 cloud VMs on Proxmox (dm1/dm2/dm3.g8.lo @ .41/.42/.43, VMIDs
  131-133), each with a dedicated /var/lib/etcd data disk, forming a healthy
  3-node etcd 3.6.12 Raft cluster (dm1 leader; put/get verified). DNS A+PTR
  records created in g8.lo. `ironetcd.sh` hardened: robust data-disk detection
  (btrfs-subvol-aware), simultaneous Type=notify start for quorum, node-side
  verify. Removed obsolete pve.gw.lo record from gw MicroDNS.

### 2026-06-29
- **feat:** `iron-partition` crate — the foundational naming-context model (D8).
  `Dn` (RFC 4514 parse/normalize/display, suffix-containment routing, serde);
  `Partition`/`PartitionId`/`ForestId`/`PartitionKind`/`ClusterRef`/`TlsRef` with
  realm-from-DN derivation; partition-scoped key encoding (`/iron/<pid>/tree/…`
  reverse-ordered so a subtree is a key prefix; escaped index keys);
  `PartitionRegistry` (crossRef-equivalent) with longest-suffix `resolve`,
  superior/subordinate navigation, per-forest schema/config lookup, and rootDSE
  naming-contexts listing. 23 unit tests, clippy-clean. First crate in the
  workspace; everything depends on it.
- **docs:** Federation moved INTO THE BASE (decision D10). The federation
  machinery — child-domain provisioning, LDAP referral chasing, cross-realm
  trust keys, the watch-fed GC/GAL aggregator, OIDC brokering hook — is built
  first-class in Phase 1 with happy-path coverage so code paths stay live.
  Only the exhaustive proving test matrix (many-partition scale, deep referral
  chains, transitive trust paths, GAL convergence, divestiture/teardown, real
  Windows AD interop) is deferred — capability is never deferred. Work plan
  reorganized accordingly; added an `iron-gc` crate.
- **docs:** Partitioning made FOUNDATIONAL (decisions D8 + D9). D8: multi-domain
  within a forest — each naming context is its own strongly-consistent Raft
  cluster, federated by Kerberos cross-realm trust + LDAP referrals + a watch-fed
  Global Catalog; never a monolithic tree. D9: multi-forest holding-company
  topology — hundreds of autonomous forests (forest = security boundary, ITAR/M&A)
  sharing a federated GAL + OIDC brokering. Added the day-one data-model contract
  (PartitionRegistry, partition-scoped keys, multi-cluster store, rootDSE naming
  contexts, realm-per-partition KDC), the `iron-partition`/`iron-gc` crates, and a
  Phase 2.5 federation-operations plan. Work plan reordered so `iron-partition` is
  built first and every crate is partition-aware from the start.
- **docs:** Corrected the backend scale analysis in ARCHITECTURE §4 — removed
  Go-etcd folklore (GC pauses, ~8 GB ceiling, 1.5 MB cap) that does not apply to
  a Rust + io_uring etcd; documented redb (on-disk, not RAM-bound) vs wal/iouring
  (in-memory) engine profiles; isolated the genuinely fundamental limits
  (single-Raft-group write serialization, snapshot recovery time) and the
  directory-layer concerns (index write amplification, large multi-valued attrs).

### 2026-06-29
- **docs:** SSO surfaces (decision D7) — RHEL native Kerberos/GSSAPI; OpenShift
  via native OIDC (`iron-oidc` crate), LDAP identity provider (day-one), and
  SPNEGO proxy; self-contained (no Keycloak). Added Tier 1.5 (app SSO) and
  posix/RFC 2307 schema attrs; clarified Windows/macOS domain join under Tier 2
  and macOS LDAP/krb5 light path under Tier 1.
- **docs:** Initial project scaffolding — README, architecture & decision
  record, project CLAUDE.md work plan, changelog, `.gitignore`, and Cargo
  workspace skeleton.
- **docs:** Recorded foundational decisions (see `docs/ARCHITECTURE.md`):
  dedicated fastetcd cluster (D1), DIT-over-flat-keyspace mapping (D2), Raft
  strong consistency (D3), OpenSSL 3.x FIPS provider via the `ossl` crate (D4),
  standalone-or-Kubernetes deployment (D5), and phased client targets (D6).
