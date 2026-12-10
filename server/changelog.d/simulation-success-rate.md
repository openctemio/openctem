### Fixed: simulation and automation rates stay within 0 to 100 %

- A simulation's detection and prevention rates are now the mean over all its runs, not the outcome of the last run. Both are fractions in 0..1 in the API.
- The attack simulation page showed the detection rate without converting the fraction to a percentage; the simulation, control testing and automation pages now write every rate through one shared formatter that never prints more than 100 % or less than 0 %.
- New checks keep `attack_simulations` rates in 0..1 and `automations` run counters consistent (no negative count, successes plus failures never above the total). They are added NOT VALID and validated in a second migration; a database that already holds out-of-range rows keeps them NOT VALID with a notice, and no row is changed. The API clamps such values on read and writes them back in range on the next run.
- The synthetic data generator writes rates in 0..1 and run counters that never add up to more than their total.
- Docs: server/docs/rfcs/RFC-012-real-bas-execution.md
