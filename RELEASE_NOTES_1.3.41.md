# MiniLang 1.3.41

Classic and Modern now support constructors named after their class. Use
`function Person(name as string)` in Classic or `Person(string name)` in
Modern. The class can define multiple constructors with different parameter
counts or types.

- Delegate with `this(...)` and `super(...)` on the same instance. Modern
  also accepts `: this(...)` and `: super(...)` in the declaration.
- Use public, protected or private constructors. Class values expose the
  public overloads. Positional calls can select an overload at runtime.
- Omit initializers on primitive, optional and untyped fields. A class-named
  constructor can also assign required object references before it finishes.
- Existing `init` methods and automatic field constructors remain supported.
  Choose either `init` or class-named constructors within a class.
- Preserve constructor side effects and visibility checks when reading
  fields directly or through local variables.

See the [constructor examples](docs/OOP.md#class-named-constructors) and the
[changelog](CHANGELOG.md).
