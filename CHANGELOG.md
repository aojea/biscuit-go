# Unreleased

- Add ECDSA `secp256r1` (P-256) key support, signature payload version 1, `NewBuilderWithSigner` (supporting `crypto.Signer` and `crypto.MessageSigner`), and `RootKeyProvider` / `RootKey` / `RootKeysByID` / `Biscuit.AuthorizerFrom` using the Go 1.25 standard library `crypto` packages (Antonio Ojea)
- Track the origin of each fact in `datalog.World` (Antonio Ojea)
- Stop a check or a policy at its first match, make an expression that does not give a boolean an error, wrap the errors of expressions in `ErrExecution`, and give rules, checks, policies and queries one time limit (Antonio Ojea)
- Refuse a rule whose head has a variable that its body does not bind (`ErrInvalidBlockRule`) (Antonio Ojea)
- Check on `Unmarshal` the symbols that each block declares and uses, and keep duplicate facts in the builders (`ErrDuplicateFact` is no longer returned) (Antonio Ojea)
- Add Datalog v3.1 `trusting` scopes (`authority`, `previous`, public keys) (Antonio Ojea)
- Add Datalog v3.1 `check all` (Antonio Ojea)
- Add the Datalog v3.1 operators `!==`, `&`, `|`, `^`, and negative integer literals (Antonio Ojea)
- Add Datalog v3.3 `reject if`, `null`, the lenient `==` / `!=`, and `.type()` (Antonio Ojea)
- Add Datalog v3.3 closures: `.any()` / `.all()`, the lazy `&&` / `||`, and `.try_or()` (Antonio Ojea)
- Add Datalog v3.3 `Array`, `Map`, and `.get()` (Antonio Ojea)
- Add Datalog v3.3 `extern::` function calls (`ExternFunc`, `WithExternFuncs`) (Antonio Ojea)
- Add third-party blocks (Datalog v3.2): `ThirdPartyBlockRequest`, `ThirdPartyBlockContents`, `NewThirdPartyBlockBuilder`, and `Biscuit.AppendThirdPartyBlock` (Antonio Ojea)

## Breaking changes

- Raise minimum Go version to 1.25 (`go.mod`) (Antonio Ojea)
- Update protobuf schema to Biscuit spec v3.3 (`b3d3fe2`), removing the `V2` suffix from `pb` message and field names (`FactV2` -> `Fact`, `RuleV2` -> `Rule`, `CheckV2` -> `Check`, `PredicateV2` -> `Predicate`, `ExpressionV2` -> `Expression`, `TermV2` -> `Term`, `Block.{Facts,Rules,Checks}V2` -> `Block.{Facts,Rules,Checks}`, and `File_biscuit_proto` -> `File_schema_proto`). Wire format and root `biscuit` package API are unchanged (#206) (Antonio Ojea)
- Update `datalog.World` methods (`AddFact`, `AddRule`, `Facts`, `Rules`, `Query`, `QueryRule`) for fact origin tracking and remove `World.QueryRuleWithError` and `Rule.Apply` (Antonio Ojea)
- The run limits of an authorization (`datalog.WithMaxFacts`, `WithMaxIterations`, `WithMaxDuration`) apply to the whole token. Before, each block after the authority block was run with limits of its own, so a token with `n` blocks could use `n` times each limit (Antonio Ojea)
- `Authorizer.Reset()` now clears all authorizer facts and derived facts even after a successful `Authorize()` (before, `Authorize()` overwrote the base world so facts persisted across `Reset()`) (Antonio Ojea)
- `Authorizer.PrintWorld()` uses the Datalog origin layout (`// Facts:` / `// origin: [...]`) across all blocks and keeps rules after `Authorize()` (Antonio Ojea)
- Expression errors in checks or policies (overflow, division by zero, type mismatch, non-boolean expression) now stop authorization with `ErrExecution` instead of counting as a non-match; an invalid regular expression in `.matches()` now returns `false` instead of an error (Antonio Ojea)
- `parser`: adopt Datalog v3.3 syntax (`{a, b}` sets, `{,}` empty set, `===` strict equality, string escapes limited to `\"`, `\\`, `\n`, `!` precedence between `+`/`-` and comparisons, `{0}`/`{true}` parsed as sets rather than parameters), remove exported AST types `Value`, `Set`, and `Parameter.Capture`, and escape only `\` and `"` in `String.String()` (Antonio Ojea)
- Refuse rules whose head has an unbound variable (`ErrInvalidBlockRule` in builders and authorizer even when the rule matches nothing; `ErrUnboundVariable` in `parser`) (Antonio Ojea)
- `Unmarshal` refuses blocks with overlapping, duplicate, or undefined symbols (`ErrSymbolTableOverlap`, `ErrMissingSymbols`); `ErrDuplicateFact` is deprecated and is no longer returned (Antonio Ojea)
- Add `AddScope` to `Authorizer` and `BlockBuilder`, add `AddAuthorityScope` to `Builder`, and raise `MaxSchemaVersion` to `4` (`SerializePolicies` now writes version `4`, which `v2.2.3` cannot load) (Antonio Ojea)
- Update the exported `parser` participle AST structs for the precedence of the Datalog v3.1 operators (Antonio Ojea)
- Raise `MaxSchemaVersion` to `6` (`SerializePolicies` now writes version `6`) (Antonio Ojea)
- `parser`: `==` / `!=` parse to Datalog v3.3 lenient equality (`HeterogeneousEqual` / `HeterogeneousNotEqual`), returning `false` / `true` on type mismatch instead of an error; blocks built from source using them now declare version `6` and signature payload v1 (Antonio Ojea)
- `parser`: `&&` / `||` parse to Datalog v3.3 short-circuiting closures (`LazyAnd` / `LazyOr`); blocks built from source using them now declare version `6` and signature payload v1, and errors on the skipped right side do not fire (Antonio Ojea)
- `parser`: `[a, b]` is an array (Antonio Ojea)

# `v2.2.3`

- Observe the datalog run deadline inside rules (#195) (Johann Queuniet)
- Fix parser grammar bugs, input validation, and add corpus tests (#202) (Antonio Ojea)
- Fix v3.0 conformance, runtime limits, proof/key validation, and authorizer bugs (#203) (Antonio Ojea)
- Linting, Go modernization, and CI improvements (#196, #197, #198, #199, #204) (Johann Queuniet, Clément Delafargue)

# `v2.2.2`

- Fix `Biscuit.Authorizer` silently dropping the options passed to it (#192) (Antonio Ojea)
- Fix the `datalog` world timeout not applying to a world without rules (#193) (Antonio Ojea)
- Retract `v2.2.1` from go modules because of the `Biscuit.Authorizer` options bug (Antonio Ojea)

# `v2.2.1`

- Change the repository organisation to `eclipse-biscuit` (#175) (Korbik)
- Support for root key ID (#151, #154) (Steven E. Harris)
- Add `SetContext` on `Builder` and `GetContext` on `Biscuit` (#153) (Benoit12345)
- Fix `deny` policy grammar (#157) (Collignon-Ducret Rémi)
- Fix panics on byte-array terms and `Set.Equal` in `datalog` (#185) (Antonio Ojea)
- Fix goroutine leak in `datalog` rule evaluation (#189) (Johann Queuniet)
- Mitigate `datalog` world timeout limitations (#181) (Johann Queuniet)
- CI and test improvements (#132, #133, #183, #184, #187) (Yaron Sheffer, Antonio Ojea)
