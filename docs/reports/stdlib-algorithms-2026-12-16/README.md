# Standardbibliothek und Runtime in MiniLang 1.3.29

Die Änderungen liegen in den beiden Worktrees auf `perf/stdlib-algorithms`. Die Vergleichsbasis ist `147a608` für MiniLangCompilerPy und `4838f6d` für MiniLangCompilerML.

## Änderungen

- **Ressourcen.** `std.reflect.resources` sammelt Verzeichniseinträge in einer geometrisch wachsenden Liste und reserviert das Ausgabe-Array von `list()` einmal. Aufwand und Kopiervolumen sind linear in der Verzeichnisgröße.
- **HashMaps.** Normale und threadsichere HashMaps bauen die Buckets bei 85 Prozent Gesamtbelegung in derselben Größe neu auf. Ab 70 Prozent Live-Belegung wächst die Tabelle. Der Concurrent-Pfad für `increment` nutzt dieselbe Einfügelogik.
- **Sortierung.** `sortFastBy` nutzt bei zu tiefen Partitionen Heapsort und garantiert damit für einen konsistenten Vergleich `O(n log n)`. Es verarbeitet die kleinere Partition direkt und legt nur die größere ab. Die stabile Sortierung erkennt vollständig geordnete Eingaben vor der Pufferallokation.
- **Teilstringsuche.** Beide Codegeneratoren begrenzen die Verifikationsarbeit nach der SIMD-Kandidatensuche. Bei ausgeschöpftem Budget setzt eine allokationsfreie Two-Way-Suche vorwärts oder rückwärts am ersten noch ungeprüften Kandidaten an. Die Suche ist für Strings und Bytes im Worst Case linear in Text- und Musterlänge.
- **Test- und Listener-Listen.** `std.test.execute` sammelt Ergebnisse in einer Liste und liefert am Ende das öffentliche Ergebnisarray. `mltest` erzeugt vorallokierte Arrays für seine generierten Runner. Der Thread-Pool speichert aktive Listener als direkt entfernbare Registrierungen. Ein Job signalisiert bei Abschluss nur aktive Listener.

## Messaufbau

Die Messungen liefen nativ unter Windows auf einem Ryzen 9 9900X. Baseline und Änderung wurden aus derselben Benchmarkquelle gebaut und in abwechselnder Reihenfolge gestartet. Die Zahlen sind Mediane der jeweiligen Mikrobenchmarks. HashMap- und Suchfälle belasten gezielt die veränderten Pfade.

| Fall | MiniLangCompilerPy | MiniLangCompilerML |
| --- | ---: | ---: |
| 1.024 Ressourcen auflisten | 1,277 → 0,332 ms | 1,361 → 0,343 ms |
| 4.096 Ressourcen auflisten | 90,458 → 1,229 ms | 91,150 → 1,399 ms |
| 16.384 Ganzzahlen, stark ungleiche Partitionen | 296,092 → 7,572 ms | 299,781 → 9,201 ms |
| 16.384 gemischte Ganzzahlen | 1,895 → 1,987 ms | 1,989 → 2,002 ms |
| 262.144 vorsortierte Ganzzahlen, stabil | 4,245 → 1,213 ms | 4,231 → 1,221 ms |

Die Ressourcen- und Sortiermessungen verwenden pro Fall fünf gepaarte Wiederholungen nach einem Aufwärmlauf und einen festen logischen Prozessor. Die Werte sind Zeiten pro Aufruf. [Rohdaten für Ressourcen und Sortierung](benchmark-results/windows-sort-resources.json)

Die HashMap-Messung umfasst je drei Prozesspaare. Nach 30.000 Lösch-/Einfügepaaren mit konstant 640 Schlüsseln blieben bei 1.024 Buckets vorher keine und nachher 181 Buckets leer.

| 100.000 erfolglose Lookups nach Churn | MiniLangCompilerPy | MiniLangCompilerML |
| --- | ---: | ---: |
| Normale Map | 842,82 → 9,87 ms | 1.328,18 → 9,59 ms |
| ThreadSafeHashMap nach `set` | 1.164,60 → 68,04 ms | 1.951,96 → 50,62 ms |
| ThreadSafeHashMap nach `increment` | 1.163,84 → 73,59 ms | 1.230,36 → 71,83 ms |

[Rohdaten für HashMaps](benchmark-results/hashmap_occupied_load-windows.txt)

Die Suchmessung verwendet vier Prozesspaare auf einem festen logischen Prozessor. Für den Langmusterfall wurden 32 erfolglose Suchen mit einem 4-KiB-Muster in 256 KiB repetitivem Text gemessen.

| Compiler und Modus | Vorwärts | Rückwärts |
| --- | ---: | ---: |
| MiniLangCompilerPy | 486,17 → 13,48 ms | 499,43 → 4,09 ms |
| MiniLangCompilerML | 485,75 → 14,14 ms | 483,96 → 4,27 ms |
| MiniLangCompilerML mit Object-Pipeline | 571,35 → 15,88 ms | 569,39 → 5,01 ms |

Der lange Suchfall mit wenigen Kandidaten wurde in allen drei Modi schneller. Die sehr kurzen Kontrollsuchen streuten. Bei zwei Millionen kurzen Rückwärtssuchen stieg etwa der ML-Median von 35,60 auf 43,94 ms. [Rohdaten für Teilstringsuche](benchmark-results/substring_search-windows.txt)

Die Messung für `std.test` und Thread-Pool-Listener verwendet neun Prozesspaare pro Compiler.

| Fall | MiniLangCompilerPy | MiniLangCompilerML |
| --- | ---: | ---: |
| 4.096 Testergebnisse sammeln | 9,697 → 0,487 ms | 7,873 → 0,349 ms |
| 8.192 gleichzeitige Listener registrieren und entfernen | 26,264 → 15,029 ms | 24,261 → 15,237 ms |
| 8.192-mal einen Listener registrieren und sofort entfernen | 25,728 → 16,546 ms | 21,073 → 13,442 ms |
| 16 Listener registrieren und entfernen | 0,028 → 0,053 ms | 0,028 → 0,042 ms |
| 2.048 gewöhnliche Jobs mit vier Workern | 18,46 → 18,10 ms | 15,368 → 15,353 ms |

Die feste Synchronisationsarbeit ist bei wenigen Listenern messbar. Die gewöhnlichen Jobs liegen im Kontrolllauf nah beieinander. [Rohdaten für Py](benchmark-results/stdlib-test-and-listeners-windows.json) und [Rohdaten für ML](benchmark-results/stdlib-test-and-listeners-windows-ml.json)

## Benchmark-Quellen

Die Benchmark-Quellen liegen in beiden Worktrees. Für einen A/B-Lauf wird dieselbe Quelle einmal mit dem unveränderten Compiler und dessen Include-Pfad und einmal mit dem neuen Compiler und dessen Include-Pfad gebaut. `benchmarks/compare_code_size.py` kann die fertigen Images abwechselnd ausführen und ihre Rohwerte speichern.

| Quelle | Aufrufargumente |
| --- | --- |
| `benchmarks/stdlib_sort_resources.ml` | `resources PFAD`, `fast-skewed`, `fast-shuffled` oder `stable-ordered` |
| `benchmarks/hashmap_occupied_load.ml` | Keine |
| `benchmarks/substring_search.ml` | Keine |
| `benchmarks/stdlib_test_and_listeners.ml` | `results ANZAHL`, `listeners ANZAHL`, `churn ANZAHL` oder `jobs ANZAHL` |

Die Funktion `write_resource_fixture(path, count)` in `tests/check_resources.py` erzeugt die Ressourcendatei für den Benchmark.

## Regressionstests

- `check_resources.py` prüft leere Verzeichnisse, 4.096 Einträge, das Überschreiten der Eintragsgrenze, beschädigte Prüfsummen und den Zugriff auf gepackte Windows-Images.
- `hashmap_occupied_load.ml` deckt laufenden Austausch von Schlüsseln und vollständig belegte Altbestände in beiden Map-Typen ab.
- `stdlib_unit_tests.ml` prüft das vollständige Sortierergebnis und begrenzt die Vergleichszahl für absichtlich stark ungleiche Partitionen. Der Vergleichszahltest schlägt auf dem Ausgangsstand fehl.
- `simd_search.ml` vergleicht die Vorwärts- und Rückwärtssuche mit einer Referenz und deckt lange, periodische, überlappende, binäre und UTF-8-Muster sowie Scalar-, SSE2- und AVX2-Dispatch ab.
- `std_test_framework.ml`, `thread_pool.ml`, `task_channel.ml` und `gc_handoff_lifetime.ml` prüfen Ergebnisreihenfolge und -zähler, wiederholte Listener-Abmeldung, Konkurrenz zwischen Abschluss, Abmeldung und Schließen sowie die Lebensdauer der Job-Handles. `check_ml2_mltest.py` prüft die Discovery und die Ausführung der erzeugten Runner.

Im Python-Worktree lassen sich die Einzeltests über `python tests/run_tests.py --only hashmap_occupied_load`, `--only stdlib_unit_tests`, `--only simd_search` und `--only "std.test:"` starten. `check_resources.py` nimmt wiederholte `--compiler`-Argumente entgegen und vergleicht dann auch die erzeugten Images.

Die neun nativen Testprogramme liefen mit beiden Compilern unter Windows und Ubuntu/WSL. Die Ressourcen-Integration bestand im monolithischen Build und in der Object-Pipeline. Die beiden Compiler erzeugten im abschließenden Object-Pipeline-Test bytegleiche DLLs und Programme unter Windows sowie bytegleiche Shared Objects und ELF-Programme unter Linux.

Die neu gebauten ML-Compiler liegen im ML-Worktree unter `build/mlc_win64.exe` und `build/mlc_linux_x64`.
