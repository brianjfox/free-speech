//! Tests of the model. Every test runs its transactions through
//! [`support::World::run`], which checks the invariants and the step rules
//! after each instruction.

mod attacks;
mod checkers;
mod end_to_end;
mod instructions;
mod random;
mod support;
