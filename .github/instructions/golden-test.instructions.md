---
description: "Test conventions: golden tests (fixtures/golden), inline table-driven tests, cmp.Diff, httptest patterns"
applyTo: "**/*.go"
---
# Test Conventions

## Golden Tests (fixture → golden comparison)

### Structure

- Fixtures (input data): `testdata/fixtures/`
- Golden output (expected results): `testdata/golden/`
- Both directories are committed to git
- Both are laid out as a raw repository is (see Raw Repository Layout in the Go conventions): a fetch golden tree holds the data under `raw/` (and `origin/`), with a `README.md` at its top, and an extract fixture passed as `args` holds its data under `raw/`. A fixture with its data at the top would still pass through the fallback of `util.RawDir`, and then so would an extractor that reads `args` itself

### Test Helpers

`pkg/{fetch,extract}/util/test/test.go` hold the comparison, and are **byte-identical copies** — as `pkg/{fetch,dotgit}/util/test/git/git.go` already are. Change one and change the other; a diff between them is the check.
- `Diff(goldenDir, gotDir)` — compares the two trees whole, covering both which files exist and their content, and returns the difference as an error

`pkg/extract/util/test/fixture.go` holds what is particular to extraction:
- `QueryUnescapeFileTree(dir, fixturePath)` — materializes fixtures with URL-escaped filenames into `dir` (pass `t.TempDir()`), returning the path and an error

`pkg/fetch/util/test/transport.go` holds what is particular to fetching:
- `CutBody` — a transport to put under a fetcher's client: the first body it hands on fails with a given error after a given number of bytes, as an HTTP/2 stream reset partway through a body does, and `Cut()` says whether it did. A test with it shows that a body cut off partway is asked for again

### URL-Escaped Filenames

Golden filenames may be URL-escaped (e.g., `%2F` for `/`). This is intentional for filesystem compatibility. Always use `QueryUnescapeFileTree()` when materializing fixtures. On the golden side the escaping is a storage detail, so the comparison brings the output into golden's domain — `escapeNames()` in each helper is the single place that knows the convention.

### When Golden Diffs Appear

If a change causes widespread golden diffs:
1. **Check determinism**: Verify `util.Write` and `types/*/Sort` are correct
2. **Check sorting**: Ensure `Sort()`/`Compare()` are updated for any new or modified types
3. **Update golden files**: If the diff is intentional, run the relevant extractor and copy the output into `testdata/golden/`. This repo does not provide a generic test flag for updating golden files.

### Comparing Against Golden

Both fetch and extract tests compare the same way:

```go
switch {
case err != nil && !tt.hasError:
    t.Error("unexpected error:", err)
case err == nil && tt.hasError:
    t.Error("expected error has not occurred")
case err != nil && tt.hasError:
    // error was expected and occurred, test passed
    return
default:
    if err := utiltest.Diff(filepath.Join("testdata", "golden"), dir); err != nil {
        t.Error("unexpected error:", err)
    }
}
```

- `Diff()` reads both trees whole, compares them as maps and **reports the difference as an error**, so **which files exist is part of the assertion**. Never walk only the output tree and look each file up in golden: that passes a run that wrote nothing.
- Files are compared **byte for byte**. `util.Write` is deterministic, so any difference at all is a regression. A comparison that has to parse and sort before it will agree is reporting a non-deterministic writer, not a comparison that is too strict — fix the writer, or the golden it is being compared against.
- **The error cases need their own arm.** Without it they fall into the comparison and fail with the whole golden tree reported missing.
- **Multi-case**: pass `filepath.Join("testdata", "golden", tt.name)`, or name the tree in a `golden` field when the case name is not filename-safe. Give each case its own tree unless every case produces the same output — a case producing a subset of a shared tree cannot be compared whole.
- A case whose expected output is nothing at all simply has no golden directory; `Diff()` reads a missing directory as an empty tree, since git cannot carry an empty one.
- Golden names are URL-escaped and `Diff()` escapes the output side to match, so no per-package handling is needed.
- The helpers **return an error rather than taking `*testing.T`**, so the test decides how to report and the helper itself can be tested (`test_test.go` beside each). Local setup helpers inside a test file follow the same rule.
- Nothing is rewritten before comparing. A fetch test aims the fetcher at its test server through the client rather than the URL (see Common Setup Patterns), so the output carries the production URLs golden holds; any other difference is a bug in the fetcher.

### Writing New Golden Tests

Golden tests also use a table-driven (test matrix) pattern with `t.Run`:

```go
tests := []struct {
    name     string
    args     string
    golden   string
    hasError bool
}{
    {
        name:   "happy",
        args:   "./testdata/fixtures/happy",
        golden: "./testdata/golden/happy",
    },
    {
        name:     "broken",
        args:     "./testdata/fixtures/broken",
        hasError: true,
    },
}
for _, tt := range tests {
    t.Run(tt.name, func(t *testing.T) {
        dir := t.TempDir()
        err := pkg.Extract(tt.args, pkg.WithDir(dir))
        switch {
        case err != nil && !tt.hasError:
            t.Error("unexpected error:", err)
        case err == nil && tt.hasError:
            t.Error("expected error has not occurred")
        case err != nil && tt.hasError:
            // error was expected and occurred, test passed
            return
        default:
            if err := utiltest.Diff(tt.golden, dir); err != nil {
                t.Error("unexpected error:", err)
            }
        }
    })
}
```

- **Single-case**: fixture/golden paths are directly under `testdata/fixtures`, `testdata/golden` (no subdirectories)
- **Multi-case**: each test case explicitly specifies `testdata/fixtures/<name>/`, `testdata/golden/<name>/` in struct fields
- **Names**: in fetch and extract alike, the error flag is `hasError` and the expected-error arm reads exactly as above; `wantErr` belongs to the inline unit tests below. An extract test names its fixture `args` and, when multi-case, its golden tree `golden`.

### Where Used

`pkg/fetch/<domain>/<name>/` (fetchers), `pkg/extract/<domain>/<name>/` (extractors), `pkg/dotgit/` (pull, log, ls, cat, find, grep etc.)

## Inline Unit Tests (table-driven)

### Pattern

Standard Go table-driven tests with subtests. No testify — use stdlib + `github.com/google/go-cmp/cmp`:

```go
func TestFoo(t *testing.T) {
    tests := []struct {
        name string
        args args
        want <type>
    }{
        {name: "case description", args: args{...}, want: ...},
    }
    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            got := Foo(tt.args.x)
            if diff := cmp.Diff(tt.want, got); diff != "" {
                t.Errorf("(-expected +got):\n%s", diff)
            }
        })
    }
}
```

### Assertion Methods

- **`cmp.Diff`** (preferred for structs/slices): `if diff := cmp.Diff(want, got); diff != "" { t.Errorf(...) }`
  - Use `cmpopts.SortSlices(...)`, `cmpopts.IgnoreFields(...)`, `cmpopts.EquateApproxTime(...)` as needed
- **Direct `==`/`!=`** (for scalars, int, bool, string): `if got != tt.want { t.Errorf("Foo() = %v, want %v", got, tt.want) }`
- **Error checks**: `if (err != nil) != tt.wantErr { t.Errorf("Foo() error = %v, wantErr %v", err, tt.wantErr) }`

### Common Setup Patterns

- **`t.TempDir()`** for file I/O tests
- **`httptest.NewTestServer`** for HTTP-dependent tests (fetch packages). Its client sends every request to the test server whatever the host, so pass `ts.Client()` through the package's `WithHTTPClient` and leave the production URLs alone. `WithHTTPClient` lives in `export_test.go`, which only the test binary compiles; don't add `With*URL` options for tests to substitute
- **`type args struct`** to group function parameters in test table
- **`type fields struct`** to decompose struct-under-test fields

### Where Used

`pkg/extract/types/**` (Sort, Compare, Contains, Accept methods), `pkg/extract/util/`
