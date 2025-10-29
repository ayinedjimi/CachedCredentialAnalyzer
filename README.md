# 🚀 CachedCredentialAnalyzer


## 📋 Description

**CachedCredentialAnalyzer** est un outil d'analyse forensique des **cached domain credentials** (DCC2) stockés dans la registry Windows (`HKLM\SECURITY\Cache`).

Permet d'établir une **timeline des logons offline** et détecter comptes inconnus (forensics intrusion) **SANS tenter de cracker les passwords**.

- --


## ✨ Fonctionnalités

### Parsing Cache Credentials

- **Lecture registry** : `HKLM\SECURITY\Cache\NL$1` à `NL$10` (10 slots max)
- **Format DCC2** : Domain Cached Credentials v2 (salted PBKDF2)
- **Extraction métadonnées** :
  - Username
  - Domain name
  - Timestamp dernier logon offline
  - UserID, PrimaryGroupID
  - Flags, Revision
- **PAS de cracking** : Hash PBKDF2 non extrait/exporté (forensics uniquement)

### Timeline Forensics

- **Tri chronologique** : Dernier logon en premier (décroissant)
- **Détection anomalies** :
  - Comptes inconnus (non présents en AD)
  - Timestamps incohérents
  - Slots corrompus
- **Export CSV** : Timeline complète pour analyse SIEM

### Interface Utilisateur

**ListView** avec colonnes :
- **Slot** : NL$1 à NL$10
- **Username** : Nom utilisateur
- **Domaine** : Domaine AD
- **Dernier Logon** : Timestamp dernier accès offline
- **État** : Valide/Invalide
- **Notes** : Observations forensics

**Boutons** :
- **Parser Cache** : Lance analyse registry
- **Exporter Timeline** : CSV UTF-8 avec BOM
- **Statistiques** : Résumé domaines/comptes

- --


## AVERTISSEMENTS CRITIQUES

### Usage Légal UNIQUEMENT

Cet outil est destiné **EXCLUSIVEMENT** à :
- Analyse forensique post-incident
- Investigation intrusions
- Audit de conformité
- Recherche académique autorisée

### INTERDIT

**NE PAS utiliser pour** :
- Cracking de passwords
- Attaques par dictionnaire
- Authentification non autorisée
- Escalade de privilèges malveillante

### Hashes DCC2

Les hashes **NE SONT PAS EXPORTÉS** par cet outil.
Seules les métadonnées (username, domain, timestamp) sont extraites.

Le hash DCC2 est :
```
PBKDF2-HMAC-SHA1(PBKDF2-HMAC-SHA1(MD4(password), username, 10240), username, 10240)
```

**Cracking extrêmement lent** : Conçu pour résister aux attaques brute-force.

- --


## Compilation

### Prérequis
- **Visual Studio 2022** (Build Tools ou Community)
- **Windows SDK 10.0+**
- **Privilèges SYSTEM** (pas seulement administrateur)

### Compilation Automatique
```cmd
go.bat
```

### Compilation Manuelle
```cmd
cl.exe /W4 /EHsc /std:c++17 /D_UNICODE /DUNICODE /O2 ^
    CachedCredentialAnalyzer.cpp ^
    /Fe:CachedCredentialAnalyzer.exe ^
    /link user32.lib advapi32.lib comctl32.lib ^
    /SUBSYSTEM:WINDOWS /MANIFESTUAC:level='requireAdministrator'
```

**Bibliothèques requises** :
- `advapi32.lib` : Registry, Privileges
- `comctl32.lib` : ListView
- `user32.lib` : GUI

- --


## 🚀 Utilisation

### Prérequis Runtime

**CRITIQUE** : Privilèges **SYSTEM** requis (pas administrateur standard).

Utiliser **PsExec** (Sysinternals) :
```cmd
psexec -s -i CachedCredentialAnalyzer.exe
```

Ou créer tâche planifiée avec compte SYSTEM :
```cmd
schtasks /create /tn "CachedCredAnalyzer" /tr "C:\path\to\CachedCredentialAnalyzer.exe" /sc once /st 00:00 /ru SYSTEM
schtasks /run /tn "CachedCredAnalyzer"
```

### Workflow

1. **Avertissement légal**
   - Lire et accepter conditions

2. **Clic "Parser Cache"**
   - Active `SE_RESTORE_NAME` privilege
   - Ouvre `HKLM\SECURITY\Cache`
   - Lit slots `NL$1` à `NL$10`
   - Parse structure DCC2_CACHE_ENTRY
   - Extrait username, domain, lastAccess
   - Tri par timestamp décroissant

3. **Vérification Timeline**
   - Comptes connus vs inconnus
   - Timestamps cohérents
   - Détection anomalies

4. **Export CSV**
   - Sauvegarde timeline
   - Import dans Excel/SIEM

5. **Statistiques**
   - Nombre domaines
   - Comptes valides/invalides
   - Résumé forensics

- --


## Aspects Techniques

### Registry SECURITY\Cache

**Chemin** : `HKEY_LOCAL_MACHINE\SECURITY\Cache`

**Values** :
- `NL$Control` : Métadonnées cache
- `NL$1` à `NL$10` : Slots credentials (max 10 par défaut)

**Protection** :
- ACL SYSTEM uniquement
- Requiert `SE_RESTORE_NAME` privilege

### Structure DCC2_CACHE_ENTRY

```cpp
struct DCC2_CACHE_ENTRY {
    WORD userNameLength;           // Longueur username (bytes)
    WORD domainNameLength;         // Longueur domain (bytes)
    WORD effectiveNameLength;
    WORD fullNameLength;
    WORD logonScriptLength;
    WORD profilePathLength;
    WORD homeDirectoryLength;
    WORD homeDirectoryDriveLength;
    DWORD userId;                  // RID utilisateur
    DWORD primaryGroupId;          // RID groupe primaire
    DWORD groupCount;              // Nombre groupes
    WORD logonDomainNameLength;
    WORD logonDomainIdLength;
    ULONGLONG lastAccess;          // FILETIME dernier logon
    DWORD revision;                // Version structure
    DWORD sidCount;
    WORD flags;
    WORD cbCheckSum;
    // Données variables suivent :
    // - Username (Unicode)
    // - Domain (Unicode)
    // - EffectiveName
    // - FullName
    // - LogonScript
    // - ProfilePath
    // - HomeDirectory
    // - HomeDirectoryDrive
    // - GroupIDs
    // - LogonDomainName
    // - SIDs
    // - Hash DCC2 (16 bytes MD4)
};
```

**Layout mémoire** :
```
[Structure fixe 72 bytes]
[Username WCHAR[]]
[Domain WCHAR[]]
[...]
[Hash DCC2 16 bytes] <- NON EXTRAIT
```

### Hash DCC2 (MS-CACHE v2)

**Algorithme** (MS-CACHE v2, Vista+) :
```
hash1 = PBKDF2-HMAC-SHA1(MD4(password), username, 10240 iterations)
hash2 = PBKDF2-HMAC-SHA1(hash1, username, 10240 iterations)
```

**Stockage** :
```
Salt = Username (lowercase)
Iterations = 10240 (par défaut)
```

**Résistance** :
- **10240 itérations** : Ralentit brute-force
- **Double PBKDF2** : Renforce sécurité vs MS-CACHE v1
- **Cracking** : ~100 hash/s sur GPU (vs millions pour NTLM)

### Privileges SE_RESTORE_NAME

**Requis pour** : Accès `HKLM\SECURITY`

**Activation** :
```cpp
TOKEN_PRIVILEGES tp;
tp.PrivilegeCount = 1;
tp.Privileges[0].Luid = LookupPrivilegeValue(nullptr, SE_RESTORE_NAME, &luid);
tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
AdjustTokenPrivileges(hToken, FALSE, &tp, ...);
```

**Vérification** :
```cmd
whoami /priv | findstr SeRestorePrivilege
```

### Timestamp FILETIME

**Format** : `ULONGLONG` = 100-nanosecond intervals depuis 1601-01-01

**Conversion** :
```cpp
FILETIME ft;
ft.dwLowDateTime = (DWORD)(entry->lastAccess & 0xFFFFFFFF);
ft.dwHighDateTime = (DWORD)(entry->lastAccess >> 32);

SYSTEMTIME st;
FileTimeToSystemTime(&ft, &st);
```

- --


# 🚀 Méthode 1: PsExec

# 🚀 Méthode 2: Tâche planifiée SYSTEM

## Logging

**Fichier** : `CachedCredentialAnalyzer.log` (même répertoire)

**Format** :
```
[2025-10-20 15:45:12] === CachedCredentialAnalyzer démarré ===
[2025-10-20 15:45:12] Activation privilège SE_RESTORE_NAME...
[2025-10-20 15:45:12] Ouverture HKLM\SECURITY\Cache...
[2025-10-20 15:45:13] Parsing slots NL$1 à NL$10...
[2025-10-20 15:45:13] Slot 1 : CORP\jdoe
[2025-10-20 15:45:13] Slot 2 : CORP\admin
[2025-10-20 15:45:13] Slot 3 : CORP\backup
[2025-10-20 15:45:13] Parsing terminé : 3 credentials trouvées
[2025-10-20 15:45:30] Export timeline réussi : C:\forensics\timeline.csv
[2025-10-20 15:46:00] === Session terminée ===
```

**Encodage** : UTF-8 avec BOM

- --


## Format CSV Export

**En-tête** :
```
Slot;Username;Domaine;DernierLogon;Valide;Notes
```

**Exemple** :
```csv
NL$1;"jdoe";"CORP";"2025-10-20 08:00:00";Valide;""
NL$2;"admin";"CORP";"2025-10-19 14:30:00";Valide;""
NL$3;"backup";"CORP";"2025-10-18 22:00:00";Valide;""
NL$4;"unknown_user";"WORKGROUP";"2025-10-17 03:45:00";Valide;"Compte inconnu (suspect)"
NL$5;"";"";N/A;Invalide;"Slot vide"
```

**Tri** : Par DernierLogon décroissant (plus récent en haut)

- --


## Scénarios Forensics

### Détection Intrusion

**Cas** : Compte inconnu dans cache

**Exemple** :
```
Slot: NL$7
Username: hacker123
Domaine: CORP
Dernier Logon: 2025-10-15 03:22:00
```

**Investigation** :
1. Vérifier si compte existe en AD
2. Corréler avec Event Log Security (Event ID 4624/4625)
3. Vérifier ACL fichiers accédés (timestamps)
4. Rechercher traces persistance (registry, scheduled tasks)

### Timeline Post-Incident

**Scénario** : Laptop volé, récupéré

**Analyse** :
1. Parser cache credentials
2. Identifier nouveaux comptes
3. Vérifier timestamps logons
4. Corréler avec logs réseau (VPN, proxy)

### Audit Conformité

**Contrôle** : Vérifier que seuls comptes autorisés ont accès offline

**Process** :
1. Export timeline
2. Comparer avec whitelist AD
3. Alerter sur comptes non autorisés

- --


## Limitations

### Scope

- **10 slots maximum** : Windows limite cache à 10 credentials par défaut
- **Domaine uniquement** : Comptes locaux non cachés
- **Session courante** : Cache global machine (pas par utilisateur)

### Configuration

Nombre de slots configuré via :
```
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon
CachedLogonsCount = 10 (défaut)
```

Valeurs possibles : 0 (désactivé) à 50

### Détection

- **Pas de PAC parsing** : Groupes SIDs non extraits
- **Hash non accessible** : Protection par design
- **Corruption** : Slots endommagés = données partielles

- --


## 🔧 Dépannage

### Erreur "Accès refusé SECURITY\Cache"

**Cause** : Privilèges insuffisants

**Solution** :
```cmd
psexec -s -i CachedCredentialAnalyzer.exe

schtasks /create /tn "CCA" /tr "C:\path\to\CachedCredentialAnalyzer.exe" /sc once /st 00:00 /ru SYSTEM
schtasks /run /tn "CCA"
```

### "Impossible d'activer SE_RESTORE_NAME"

**Cause** : Token sans privilège

**Vérification** :
```cmd
whoami /priv
```

Doit afficher :
```
SeRestorePrivilege    Restaurer les fichiers et les répertoires    Désactivé
```

**Solution** : Lancer avec compte SYSTEM (pas administrateur standard)

### Aucun slot trouvé

**Cause** : Cache désactivé ou vide

**Vérification** :
```cmd
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v CachedLogonsCount
```

Si `0` : Cache désactivé

**Solution** :
- Activer cache (GPO ou registry)
- Logon au moins une fois offline

### Timestamps invalides

**Cause** : Slot corrompu

**Indication** : LastAccess = 0 ou 0xFFFFFFFFFFFFFFFF

**Solution** : Ignorer slot (marqué "Invalide")

- --


## 🔒 Contexte de Sécurité

### Cached Credentials

**But** : Permettre logon offline quand DC indisponible

**Mécanisme** :
1. Logon avec credentials domaine
2. DC valide credentials
3. Windows stocke hash DCC2 localement
4. Prochains logons offline : validation locale vs cache

**Sécurité** :
- Hash DCC2 (PBKDF2) vs NTLM (MD4)
- ACL SYSTEM uniquement
- Limité à 10 slots (rotation FIFO)

### Attaques Connues

#### DCC2 Cracking
**Outil** : Hashcat (mode 2100)

**Performance** :
- CPU : ~100 hash/s
- GPU (RTX 4090) : ~10,000 hash/s

**Défense** :
- Passwords complexes (14+ caractères)
- Désactiver cache si possible
- Monitoring accès SECURITY\Cache

#### Offline Attacks
**Scénario** : Extraction disque, lecture cache

**Défense** :
- BitLocker (chiffrement disque)
- TPM + PIN
- Désactivation cache (CachedLogonsCount = 0)

- --


## Recommandations Forensics

### Collecte Preuves

1. **Dump registry** :
   ```cmd
   reg save HKLM\SECURITY security.hiv
   reg save HKLM\SAM sam.hiv
   ```

2. **Hachage fichiers** :
   ```cmd
   certutil -hashfile security.hiv SHA256
   ```

3. **Timeline export** :
   - Utiliser cet outil
   - Sauvegarder CSV avec hash

### Corrélation Logs

**Event Log Security** :
- **4624** : Logon réussi (Type 2 = interactive)
- **4625** : Logon échoué
- **4648** : Logon avec credentials explicites

**Filtre cached logon** :
```xml
<QueryList>
  <Query Id="0">
    <Select Path="Security">
      *[System[(EventID=4624)]]
      and
      *[EventData[Data[@Name='LogonType']='11']]
    </Select>
  </Query>
</QueryList>
```

**LogonType 11** = CachedInteractive

### Analyse Disque

**Artefacts complémentaires** :
- Prefetch : `C:\Windows\Prefetch\*.pf`
- USN Journal : Fichiers accédés
- Shellbags : Dossiers explorés

- --


## Développements Futurs

### Améliorations

- **Énumération SIDs** : Extraction groupes
- **Parsing GPO** : Lecture CachedLogonsCount
- **Diff AD** : Comparaison avec comptes AD actuels (LDAP)
- **Export JSONL** : Format SIEM-friendly
- **Hash MD5** : Export metadata hash (forensics integrity)

### Intégrations

- **SIEM** : Splunk/ELK forwarder
- **Volatility** : Plugin memory forensics
- **Autopsy** : Module timeline
- **KAPE** : Target collection

- --


## 🔗 Ressources

### Documentation Microsoft

- **MS-CACHE** : Cached Domain Credentials Specification
- **MS-SAMR** : Security Account Manager Protocol
- **Winlogon** : Interactive Logon Architecture

### Outils Complémentaires

- **CrackMapExec** : Énumération credentials (offensif)
- **Mimikatz** : Extraction cache (dump LSASS)
- **John the Ripper** : Cracking DCC2 (lent)
- **Hashcat** : Mode 2100 (MS-Cache 2)

### Références Sécurité

- **MITRE ATT&CK** : T1003.005 (Cached Domain Credentials)
- **ANSSI** : Recommandations authentification Windows
- **NIST SP 800-63B** : Digital Identity Guidelines

### Papers

- **"Breaking DCC2"** : Analysis PBKDF2 implementation
- **"Cached Credentials Forensics"** : SANS DFIR

- --


## FAQ

### Pourquoi privilèges SYSTEM et pas admin ?

`HKLM\SECURITY` a ACL restrictive SYSTEM uniquement.
Administrateur standard = accès refusé.

### Hash exportable pour analyse ?

**NON**. Cet outil est forensics uniquement.
Extraction hash = usage offensif (hors scope).

### Différence MS-CACHE v1 vs v2 ?

| Version | OS | Algorithme | Sécurité |
|---------|----|-----------|----|
| v1 | XP/2003 | MD4(MD4(password)+username) | Faible |
| v2 | Vista+ | PBKDF2(PBKDF2(MD4(password), user, 10240), user, 10240) | Fort |

### Cache affecté par password reset ?

**NON**. Cache persiste jusqu'à :
- Nouveau logon (rotation FIFO si 10 slots pleins)
- Clear manuel registry
- Désactivation cache (CachedLogonsCount = 0)

### Détection anti-forensics possible ?

Attaquant peut :
- Effacer registry `NL$*`
- Modifier timestamps (requiert SYSTEM)

**Contre-mesure** :
- Log accès `SECURITY` hive (Sysmon Event ID 12/13)
- Write-ahead logging (copie disque)

- --


## 📝 Changelog

### v1.0 (2025-10-20)
- Version initiale
- Parsing DCC2 complet
- Timeline export CSV
- Statistiques domaines
- Logging UTF-8
- Interface française
- Avertissements légaux

- --


## 👤 Auteur

**WinToolsSuite Project**
Outil développé dans le cadre de la suite forensics Windows.

- --


## 📄 Licence

Usage libre pour analyse forensics légitime.
**INTERDIT** : Cracking passwords, usage offensif.

**AUCUNE GARANTIE FOURNIE - USAGE À VOS RISQUES.**

- --

**CachedCredentialAnalyzer - Timeline Forensics Sans Cracking**


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>