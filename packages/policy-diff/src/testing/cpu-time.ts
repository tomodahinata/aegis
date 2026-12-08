/**
 * CPU time this process has used, in milliseconds, for the tests that pin linear-time parsing: unlike
 * wall-clock time it does not depend on what else the machine runs. User and system time are added up
 * because Linux only estimates the split between them, so `user` alone can stay 0 over a short run. (A copy of
 * the scanner's helper: a package's tests cannot import another package's unexported files.)
 */
export function cpuMs(): number {
  const { user, system } = process.cpuUsage();
  return (user + system) / 1000;
}
