# AGENTS.md

`de.cuioss:cui-java-tools` (Java module `de.cuioss.java.tools`): a Java utility library without runtime dependencies, a curated replacement for parts of Guava and Apache Commons. Published on Maven Central.

## Build and test

- Build: `./mvnw clean install`
- All tests: `./mvnw test`
- One test: `./mvnw test -Dtest=ClassName#methodName`
- Coverage: `./mvnw -Pcoverage verify`
- Javadoc check: `./mvnw clean verify -Pjavadoc`
- Pre-commit: `./mvnw -Ppre-commit clean verify`

- The build needs JDK 25 but compiles for Java 21 (`maven.compiler.release`).
- Run the pre-commit profile before every commit. It rewrites files (license headers and OpenRewrite recipes, some of which change code), and a green build can still have changed files or left markers, so check `git status`, fix every error and warning, review the diff and commit it.
- Never commit a recipe marker (`/*~~(...)~~>*/`). Fix the finding or, for a cuioss recipe, put `// cui-rewrite:disable <RecipeName>` before the element's first annotation.
- Build and test through Maven and JUnit only; don't run `javac` or write ad-hoc verifier classes.

## Code conventions

- Java 21 language and API level.
- No runtime dependencies: `module-info.java` requires Lombok and JSpecify `static` only.
- Wrap or decorate standard Java rather than reimplementing it; builders for complex construction, immutable objects where possible.
- JSpecify adoption is in progress (only `de.cuioss.tools.logging` is `@NullMarked`). When you touch a package, mark it `@NullMarked` in `package-info.java` and annotate exceptions with `@Nullable`. Lombok `@NonNull` (runtime check) complements it and does not replace it.
- Prefer records for data carriers, package-private over public, final fields and immutable collections.
- Throw and catch specific exception types, not `Exception` or `RuntimeException`.
- Every public and protected type has Javadoc; every package has a `package-info.java`.
- Log through `de.cuioss.tools.logging.CuiLogger` (`private static final CuiLogger LOGGER`): `%s` placeholders, the exception as first argument. No slf4j, log4j, `System.out` or `System.err`.
- Templated messages are `LogRecord` constants in DSL-style nested classes, numbered INFO 001–099, WARN 100–199, ERROR 200–299, and documented in `doc/LogMessages.adoc`. `{}` placeholders work too; there is no FATAL level.
- Documentation is AsciiDoc: cross-reference with `xref:` and put a blank line before every list. Update it and the Javadoc when API, features or configuration change.

## Testing

- JUnit 5, Arrange-Act-Assert, no dependency on execution order.
- Use `@ParameterizedTest` for three or more similar variants.
- No Mockito, PowerMock or Hamcrest.
- Test data comes from `cui-test-generator`. `cui-test-value-objects` and `cui-test-juli-logger` are not dependencies of this project.
- Test every public API and keep line and branch coverage at 80% or more.

## Public API

- Treat every public API change deliberately.
- Remove public members, enum constants included, only through deprecation: `@Deprecated(since = "<version>", forRemoval = true)`, removal in the next major release.
- Delete unused internal code directly.

## Working rules

- Ask the user when in doubt; don't guess APIs or standards.
- Research current best practice before proposing a change.
- Ask before adding a dependency.
- Extend existing documents; create a new one only when asked.
- Don't work around security controls, and keep sensitive data out of logs and output.
- Put temporary and generated files in `.plan/temp/`.

## Git workflow

`main` is protected: never push to it directly. Use the `gh` CLI for GitHub.

1. Create a branch named `feature/*`, `fix/*`, `chore/*` or `release/*`.
2. Run the pre-commit profile, then commit.
3. Push and open a pull request against `main` (`gh pr create`).
4. Wait for CI and the review bots: `gh pr checks --watch`.
5. Answer every review comment and resolve its thread
   (`gh api --paginate repos/{owner}/{repo}/pulls/<number>/comments`):
   - clearly valid and fixable: fix it, push, reply with what changed;
   - you disagree, or it is out of scope: reply with the reason;
   - not certain: ask the user before acting.
6. Don't merge or enable auto-merge unless the user says so. `main` has a merge queue: `gh pr merge --squash` enqueues, and `--delete-branch` is rejected.
7. After the merge: `git checkout main && git pull`.

## Releases

Merging a change of `release.current-version` in `.github/project.yml` publishes to Maven Central, and a
published version cannot be withdrawn. Never change it in an ordinary pull request, and don't dispatch the
`Release` workflow unless the user asks for a release. Releases follow the runbook
`.claude/skills/release/SKILL.md`; never run Maven release goals by hand.
