# AutoReverse — 1:1 Functional Reversibility Benchmark Report

- **Generated:** 2026-12-13T17:41:59.509Z
- **AI Deobfuscation:** OFF (100% deterministic local pipeline)
- **Round-Trip Compilation:** 4/4 PASS
- **1:1 Behavioral Equivalence:** 4/4 PASS
- **Average Normalized Code Similarity:** 94.14%
- **Average XML / Manifest Fidelity:** 97.81%

| App | Class Cov | Method Cov | Code Sim | XML Fidelity | Native JNI | Round-Trip Build | 1:1 Behavior |
|---|---|---|---|---|---|---|---|
| `01-hello-calc` | 100% | 100% | 97.5% | 96.79% | N/A | PASS | PASS (14/14 lines) |
| `02-notes-complex` | 100% | 100% | 98.79% | 98.15% | N/A | PASS | PASS (7/7 lines) |
| `03-native-jni` | 100% | 100% | 97.09% | 98.15% | 100% (C rebuilt) | PASS | PASS (5/5 lines, Ghidra .so) |
| `04-obfuscated-sim` | 100% | 100% | 83.18% | 98.15% | N/A | PASS | PASS (3/3 lines) |

## 01-hello-calc — Hello Calc (Java + Resources + Generics + Enum)
- Package: `com.autoreverse.hellocalc`
- Functional 1:1 Verdict: **PASS**

| File | Category | Status | Similarity |
|---|---|---|---|
| `app/src/main/java/com/autoreverse/hellocalc/BehaviorSuite.java` | java | matched | 100% |
| `app/src/main/java/com/autoreverse/hellocalc/CalcEngine.java` | java | matched | 93.12% |
| `app/src/main/java/com/autoreverse/hellocalc/MainActivity.java` | java | matched | 98.8% |
| `app/src/main/java/com/autoreverse/hellocalc/Operation.java` | java | matched | 98.06% |
| `app/src/main/AndroidManifest.xml` | xml | matched | 100% |
| `app/src/main/res/layout/activity_main.xml` | xml | matched | 93.94% |
| `app/src/main/res/values/colors.xml` | xml | matched | 100% |
| `app/src/main/res/values/dimens.xml` | xml | matched | 90% |
| `app/src/main/res/values/strings.xml` | xml | matched | 100% |

## 02-notes-complex — Notes Complex (Multi-Package + Lambdas + Switch-String + Assets + Components)
- Package: `com.autoreverse.notes`
- Functional 1:1 Verdict: **PASS**

| File | Category | Status | Similarity |
|---|---|---|---|
| `app/src/main/java/com/autoreverse/notes/BehaviorSuite.java` | java | matched | 98.79% |
| `app/src/main/java/com/autoreverse/notes/data/NoteNotFoundException.java` | java | matched | 100% |
| `app/src/main/java/com/autoreverse/notes/data/NoteRepository.java` | java | matched | 96.05% |
| `app/src/main/java/com/autoreverse/notes/model/Note.java` | java | matched | 96.67% |
| `app/src/main/java/com/autoreverse/notes/sync/SyncReceiver.java` | java | matched | 100% |
| `app/src/main/java/com/autoreverse/notes/sync/SyncService.java` | java | matched | 100% |
| `app/src/main/java/com/autoreverse/notes/ui/NotesActivity.java` | java | matched | 100% |
| `app/src/main/AndroidManifest.xml` | xml | matched | 100% |
| `app/src/main/res/layout/activity_notes.xml` | xml | matched | 94.44% |
| `app/src/main/res/values/strings.xml` | xml | matched | 100% |
| `app/src/main/assets/seed-notes.json` | asset | matched | 100% |

## 03-native-jni — Native JNI (Java + Real Compiled x86_64 C Shared Library)
- Package: `com.autoreverse.nativejni`
- Functional 1:1 Verdict: **PASS**

| File | Category | Status | Similarity |
|---|---|---|---|
| `app/src/main/java/com/autoreverse/nativejni/BehaviorSuite.java` | java | matched | 100% |
| `app/src/main/java/com/autoreverse/nativejni/MainActivity.java` | java | matched | 100% |
| `app/src/main/java/com/autoreverse/nativejni/NativeBridge.java` | java | matched | 91.26% |
| `app/src/main/AndroidManifest.xml` | xml | matched | 100% |
| `app/src/main/res/layout/activity_main.xml` | xml | matched | 94.44% |
| `app/src/main/res/values/strings.xml` | xml | matched | 100% |
| `app/src/main/cpp/libnativecalc.c` | native-c | matched | 100% |

## 04-obfuscated-sim — Obfuscated Sim (R8-style Mangled Identifiers + Stripped Debug Info)
- Package: `com.autoreverse.obfsim`
- Functional 1:1 Verdict: **PASS**

| File | Category | Status | Similarity |
|---|---|---|---|
| `app/src/main/java/com/autoreverse/obfsim/BehaviorSuite.java` | java | matched | 86.07% |
| `app/src/main/java/com/autoreverse/obfsim/MainActivity.java` | java | matched | 79.7% |
| `app/src/main/java/com/autoreverse/obfsim/a.java` | java | matched | 83.76% |
| `app/src/main/AndroidManifest.xml` | xml | matched | 100% |
| `app/src/main/res/layout/activity_main.xml` | xml | matched | 94.44% |
| `app/src/main/res/values/strings.xml` | xml | matched | 100% |
