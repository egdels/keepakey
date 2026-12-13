# Third-party notices

The source in this repository is the project's own. Nothing foreign is in the Android app.

The desktop packages contain, besides the app:

| Component | License |
|---|---|
| [OpenJDK](https://openjdk.org) runtime, as built by the JDK the package is made with | GPL-2.0 with the Classpath Exception |
| [OpenJFX](https://openjfx.io) (JavaFX) | GPL-2.0 with the Classpath Exception |
| `msvcp140_1.dll`, `msvcp140_2.dll` (Windows only, part of JavaFX), other Microsoft C++ runtime files as part of Java | Microsoft Visual C++ Redistributable |

The packages bring the license texts of the runtime's parts, of JavaFX and of what it contains (JPEG
library, Mesa and PipeWire headers), and this project's own in the folder `legal` of the runtime. Both are
used unchanged. This software is based in part on the work of the Independent JPEG Group.

Only for building and testing, in neither app: Gradle and its wrapper (Apache-2.0), the Android
Gradle plugin (Apache-2.0), JUnit 4 (EPL-1.0) and Hamcrest (BSD-3-Clause). The test databases were
written with pykeepass (GPL-3.0), see `tools/make_test_databases.py`.
