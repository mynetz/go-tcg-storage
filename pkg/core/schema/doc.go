// Copyright (c) 2021 by library authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package schema defines the tables of TCG Storage SPs as hosts and TPers
// share them: the number of each column of a table, and the values of the
// enumerated types that columns hold.
//
// Column numbers are untyped constants named after the table and the
// column, such as CPINPIN for the PIN column of the C_PIN table, so they
// serve as the uint of the Get and Set helpers in pkg/core/table and as
// any other integer. Methods address columns by these numbers, and ACEs
// list them to say which columns they grant (Core Spec §5.1.3.2).
//
// Enumerated types are Go types named after the types of the Core Spec,
// with a constant for each value that the specifications name and a
// String method that returns that name.
//
// The package imports nothing of go-tcg-storage, so that both sides of
// the interface can use it: hosts, and TPers such as a simulator.
//
// Ref: Core Spec §3.2.1.1; §5.1.3; §5.3.2; §5.4.2.
package schema
