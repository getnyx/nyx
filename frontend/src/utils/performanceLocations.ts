import type { PerformanceEvidence } from '../api/types';
import type { SourceLocation } from './sourceLocation';

type Step = SourceLocation & { name: string; kind: string };

export function performanceLocations(
  work: PerformanceEvidence,
  path: string,
): Step[] {
  const steps: Step[] = [];
  const trace = work.trace ?? [];
  const driver = trace[0]?.path || path;
  if (work.loop_span) {
    steps.push({
      ...work.loop_span,
      path: driver,
      name: work.function,
      kind: 'Loop',
    });
  }
  if (work.recursion?.branches.length) {
    const { branches, parameters } = work.recursion;
    return branches.map(({ span, decrements }) => {
      let name = work.function;
      if (parameters?.length && decrements?.length === parameters.length) {
        const args = parameters.map((param, i) =>
          decrements[i] ? `${param} - ${decrements[i]}` : param,
        );
        name += `(${args.join(', ')})`;
      }
      return { ...span, path, name, kind: 'Recursive call' };
    });
  }
  for (const [i, frame] of trace.entries()) {
    steps.push({
      ...frame.span,
      name: frame.function,
      path: frame.path,
      kind: i === trace.length - 1 ? 'Operation' : 'Call',
    });
  }
  if (!trace.length) {
    steps.push({
      ...work.operation_span,
      path,
      name: work.function,
      kind: 'Operation',
    });
  }
  return steps;
}
