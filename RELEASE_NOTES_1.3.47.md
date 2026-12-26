# MiniLang 1.3.47

Public class methods with fixed parameter lists can now be overloaded in
Classic and Modern syntax. Instance and static overload families use argument
count and runtime types to select a signature, including default arguments.

Derived classes can add overloads or replace an inherited signature with
`override`. A `super` call selects an overload from the base class and calls
the inherited implementation directly. Existing interface contracts and
native library calls also work with overloaded methods.
