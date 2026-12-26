# Classes and interfaces

MiniLang classes add single inheritance and virtual instance methods to the
existing struct object model. Class instances still report `"struct"` from
`typeof`.

## Classes, overrides, and `super`

```ml
interface Named
  function name() returns string
end interface

class Animal implements Named
  nameText as string = "unknown"

  function name() returns string
    return this.nameText
  end function
end class

class Dog extends Animal
  override function name() returns string
    return super.name() + "!"
  end function
end class

function display(value as Animal) returns string
  return value.name()
end function

function main(args)
  print display(Dog(nameText = "Bello"))  // Bello!
  return 0
end function
```

An override requires `override function`, even when the base method is
abstract. Parameter count, parameter types, optional markers, variadic status,
return type, and visibility must match the inherited method. A method marked
`final function` cannot be overridden. `super.method(...)` calls the nearest
inherited implementation and accepts positional or named arguments, including
defaults declared by that implementation. Static methods cannot override
instance methods.

`abstract class` cannot be instantiated and may declare `abstract function`
methods without bodies. A concrete descendant must implement every inherited
abstract method. `final class` cannot be extended. Class inheritance is single:
one class may name at most one base class.

## Class-named constructors

Declare a constructor with the class name and no return type. Classic uses
`function` and `end function`. Modern omits both. The following two classes
have the same behavior.

```ml
class Person
  private name as string
  age as int

  public function Person()
    this("unknown")
  end function

  public function Person(name as string)
    this.name = name
  end function

  public function Person(age as int)
    this.age = age
  end function
end class

ada = Person("Ada")
other = Person(28)
```

```csharp
class Person {
    private string name;
    int age;

    public Person() : this("unknown") {}
    public Person(string name) { this.name = name; }
    public Person(int age) { this.age = age; }
}

dynamic ada = new Person("Ada");
dynamic other = new Person(28);
```

A class can declare multiple constructors with different parameter counts
or types. Parameter names and defaults do not distinguish duplicate signatures.
Declaring a constructor replaces the automatic field constructor. A zero-argument
call then needs an accessible overload accepting zero arguments. Constructors
can be public (the default), protected or private. They are never overridden.
A class value used as a factory exposes only public overloads.

Field initializers run once per object before the constructor body. In classes
with class-named constructors, a field without an explicit initializer starts
at `0` for integers, `0.0` for floats, `false` for booleans and `""` for strings.
Untyped and optional fields start at `void` (`null` in Modern). A non-optional
object reference needs an initializer or an assignment during construction.
Returning an object with such a field still unset raises error 1308.

Use `this(...)` to delegate to another constructor and `super(...)` for the
base class. In Classic, put the call first in the body. Modern also accepts
`: this(...)` or `: super(...)` between the parameter list and the body.
All constructors in a chain work on the same instance. Delegation cycles
are rejected. A derived constructor without explicit delegation calls the
accessible zero-argument base constructor. A subclass of a class with named
constructors gets its own implicit zero-argument constructor if it declares
none.

Direct calls support named arguments and trailing parameter defaults. For
positional calls with dynamic arguments, the constructor is selected at
runtime using the argument types. Typed parameters take precedence over
untyped ones. Equally specific matches prefer fewer omitted defaults.
An ambiguous or missing match is a compile error when known statically
and raises error 1308 during dynamic dispatch.

## Existing initializers and field constructors

Existing classes can keep using `init`. Declaring both `init` and class-named
constructors in one class is an error.

An optional `init(...)` method defines the class constructor's parameter list.
The constructor creates the object with its field defaults, then calls the
most-derived initializer. Primitive, untyped and optional fields receive the
same automatic defaults as in class-named constructors. With `init`, a
non-optional object reference still needs a field initializer.
An inherited `init` is used unless it is overridden. An overriding initializer
can call `super.init(...)` explicitly.

```ml
class Person
  private secret as string = ""
  public name as string = ""

  function init(name as string, secret as string = "default")
    this.name = name
    this.secret = secret
  end function
end class

first = Person("Ada")
second = Person(secret = "private", name = "Bea")
factory = Person
third = factory("Cal")
```

`init` must be public, nonvariadic, nonabstract, and return `void`. Without
either kind of constructor, the automatic constructor accepts only public fields, with inherited fields
first. Nonpublic fields need defaults and cannot be supplied by callers.
Direct calls accept named arguments and field or parameter defaults. Calls
through a class value accept positional arguments within the supported arity
range; omitting arguments that way requires trailing defaults.

## Visibility

Fields and methods are public by default. `private` allows access from the
declaring class, including another instance of that class. `protected` also
allows access from descendants. The compiler checks access through `this`,
stable local aliases, typed parameters, and qualified static calls. Overrides
must keep the inherited visibility. A private base method cannot be overridden
or called through `super`.

## Interface inheritance

Interfaces describe public instance methods and may inherit several contracts:

```ml
interface Named
  function name() returns string
end interface

interface Ranked
  function rank() returns int
end interface

interface RankedName extends Named, Ranked
end interface
```

A class or struct that implements `RankedName` must implement both inherited
methods. `value is RankedName`, `value is Named`, and `value is Ranked` all
recognize such an instance. Cycles and conflicting inherited method signatures
are compile errors. Interfaces declare contracts; they do not provide default
method bodies.

## Auto-properties, events and function attributes

An auto-property stores a value per instance. It uses ordinary member reads
and writes, with the declared type, optionality and visibility checked by
the compiler and runtime. A property without an initializer follows the
same constructor rules as a field. Reflection lists it under `propertyNames`.

```ml
class Counter
  property value as int = 0
  event Changed(value as int)

  @[Example.Operation("increment", 1)]
  function increment()
    this.value = this.value + 1
    this.emit_Changed(this.value)
  end function
end class
```

In Modern source, write `property int value = 0;` and
`event Changed(int value);`. The attribute syntax is the same in both
dialects. Properties and events are available on ordinary classes.

Subscribe with `counter.subscribe_Changed(handler)` and unsubscribe with
`counter.unsubscribe_Changed(handler)`. The emitter is private to the
declaring class. It calls a snapshot of the subscriptions in registration
order. A callback can change subscriptions during delivery and the changes
apply to later emissions. Subscribing the same callable twice uses one
subscription.

Attributes can annotate functions, methods and interface requirements.
An attribute accepts a qualified name and optional string, integer and
boolean arguments. Multiple attributes preserve their source order. The
native library manifest exposes these declarations in
`attributedFunctions`, with each attribute's name and arguments.
Reading the manifest does not execute the annotated code.

## Current limits

Classes have one base class, methods use exact override signatures rather than
covariant returns, and static methods do not participate in virtual dispatch.
The compiler currently infers nonpublic access through stable aliases and
declared parameter types; a value whose class is only known at runtime cannot
receive compile-time member-access validation.

## Method overloads

Public class methods with fixed parameters can share a name when their
parameter signatures differ. Parameter names, default values, and return
types alone cannot distinguish overloads. A family consists of either
instance methods or static methods.

Classic:

```ml
class Formatter
  function show(value as int) returns string
    return "number: " + value
  end function
  function show(value as string) returns string
    return "text: " + value
  end function
end class
```

Modern:

```ml
class Formatter {
  string show(int value) { return "number: " + value; }
  string show(string value) { return "text: " + value; }
}
```

MiniLang matches the argument count and runtime types using the same
ranking as constructor overloads. Typed parameters take precedence over
dynamic parameters, and a matching overload that uses fewer defaults
takes precedence when the type ranks are equal. A call with no matching
overload or an unresolved tie produces a method error. When the method
receiver is known to the compiler, named arguments can use parameter names
shared by the overloads for the supplied arity.

A derived class can add a signature or use `override` to replace an
inherited instance signature. An instance receiver with a known base type
selects from the base class's overloads, and the selected signature
dispatches virtually. `super.show(...)` selects from the base class's
overloads and calls the inherited implementation directly.

## Method dispatch and generated code

When a method name and arity have one or two implementations in the complete
program, the compiler checks the receiver's struct ID and calls the matching
method directly. Larger method sets retain the two-entry polymorphic inline
cache. A required typed parameter whose class has no descendants can also
select a direct method call; a base class with descendants stays virtual.
Arguments are evaluated in source order, and an invalid receiver still produces
the ordinary catchable method error. Dynamic calls with more than eight total
arguments preserve the caller's outgoing stack arguments in both compilers.

See the [OOP dispatch evaluation](reports/OOP_DISPATCH_2026-11-14.md) for
Windows/Linux runtime samples, compiler time, code size, memory and byte parity.

## Binary parity

Starting with compiler 1.3.2, the Python and self-hosted compilers produce
byte-identical Windows x64 and Linux x64 images for the OOP regression
programs. This includes direct and first-class construction, method overrides,
static methods, and inherited interfaces. The regression compares both build
pipelines and runs a canonical image for each fixture and target. The current
matrix includes single- and two-implementation dispatch, a nine-argument call,
wrong-receiver errors and guarded typed parameters.

## Discovering native library declarations

`std.reflect.discovery` reads MiniLang module metadata directly from the
contents of a DLL or SO without executing library code.

```ml
import std.reflect.discovery as discovery

catalog = discovery.scan("plugins")
for each library in catalog.libraries
  for each declaration in library.types
    if declaration.moduleId == library.moduleId then
      print declaration.name
    end if
  end for
end for
```

`inspectLibrary(path)` reads one library and can inspect either x64 target
from a supported host. `inspectLibrary(path, "windows-x64")` also checks the
expected target. `scan` checks the current target's library files in the
immediate directory, returns them in filename order, and reports rejected
files through `catalog.failures`.

Type records describe the declaration and its owning source module. Names for
bases, interfaces and attributes retain their original spelling. The reader
checks the metadata checksums and reports the recorded ABI fingerprint.

## Opening a standalone native library

For trusted MiniLang libraries on Windows and Linux x64, the runtime reader
can open an absolute path that was unknown when the host was compiled.
It checks the module's exported descriptor against the metadata before
providing access. The library uses its own MiniLang runtime.

```ml
import std.reflect.runtime as reflect

function inspectPlugin(pluginPath)
  library = reflect.loadLibrary(pluginPath)
  defer library.close()
  for each declaration in library.types()
    print declaration.name
  end for
  print library.callInt0("example.plugin.version")
end function
```

`callInt0` accepts the qualified name of a top-level function declared with
no parameters and return type `int`. Libraries with compiled MiniLang DLL or
SO dependencies continue to use a compiled import. The loader allows one
runtime handle per module identity and holds it during each call. `close()`
runs the library's shutdown before releasing the OS handle. A busy shutdown
leaves the handle available for a later close attempt.

Type declarations returned by `types()` are metadata. Creating a managed
class in the host requires that the type be part of the compiled program.

## Checking a plugin deployment

`std.reflect.deployment.planLibrary(path, searchDirectories)` inspects an
entry DLL or SO and its transitive MiniLang dependencies. It checks the
recorded module identities, ABI fingerprints, target and runtime flags and
returns the manifests in dependency-first order. A sibling file takes
precedence over the explicitly supplied directories. Use consistently
qualified paths when passing directories and entry files.

```ml
import std.reflect.deployment as deployment

function checkPlugin(pluginPath, bundleDirectory)
  order = deployment.planLibrary(pluginPath, [bundleDirectory])
  for each module in order
    print module.path
  end for
end function
```

The plan is suitable for diagnostics before binding a plugin. It reads files
as data, with no module initialization.

## Attaching a plugin to a managed host

`std.reflect.shared.loadLibrary(path)` opens a trusted MiniLang DLL or SO
built after the executable. The host must import the plugin's native
dependencies when the host is compiled. The loader matches those dependencies
by module identity and ABI and attaches the plugin to the host's heap.

A plugin for this API has one entry package. It can provide a parameterless
`createPlugin()` factory and declare ordinary classes. A host invokes the
factory with `shared.loadLibrary(pluginPath).create()`. It can instantiate a
named class with `library.findType("example.plugin.Counter").create()` when
the class is concrete and its constructor accepts zero arguments.
`TypeInfo.isInstance(value)` checks the resulting class identity.
`TypeInfo.invoke0(value, methodName)` invokes a public parameterless method.

Plugin classes receive runtime type IDs. The host can pass plugin instances
to typed parameters, use `is` with an imported interface and invoke its
methods using ordinary member-call syntax. Dispatch also recognizes
inherited interfaces. Rebuild the plugin with a compiler that emits the
dynamic dispatch table to use this feature.

```ml
function run(counter as contract.Countable)
  return counter.increment()
end function

library = shared.loadLibrary(absolutePluginPath)
counter = library.findType("example.plugin.Counter").create()
print run(counter)
```

`shared.loadLibrary(path, true)` opens the image and defers attachment
until the first managed operation. Closing during this phase releases the
OS reference and lets the host load the same module identity again.
`close()` returns true when it releases that reference. A managed call
attaches and initializes the library on first use.

After attachment, `close()` closes access through the library and its
`TypeInfo` handles and returns false. The image stays mapped until process
exit so existing objects, callbacks, static literals and active code on the
shared heap remain valid. For libraries using their own runtime,
`std.reflect.runtime` supports physical unload following managed shutdown.
