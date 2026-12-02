// 离散份额事实语言：解析、约束求解与结论分类。
// 所有数值都是合成的离散整数份额；求解器在有限定义域上做回溯枚举。

export class FactParseError extends Error {
  constructor(text, detail) {
    super(`无法解析事实投影 ${JSON.stringify(text)}：${detail}`);
    this.name = 'FactParseError';
    this.code = 'FACT_PARSE';
  }
}

export class SolveLimitError extends Error {
  constructor(limit) {
    super(`约束枚举超过上限 ${limit}，请缩小定义域或增加约束`);
    this.name = 'SolveLimitError';
    this.code = 'SOLVE_LIMIT';
  }
}

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;
const FACT_RE =
  /^\s*([A-Za-z_][A-Za-z0-9_]*(?:\s*\+\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*(>=|<=|>|<|!=|=)\s*(-?\d+(?:\.\d+)?)\s*$/;

/**
 * 解析形如 `recycled>=3`、`recycled=3`、`binder+recycled=7` 的投影事实。
 * 返回规范化约束：{ raw, terms:[{name,coeff}], op, rhs, variables }
 */
export function parseFact(text) {
  if (typeof text !== 'string' || !text.trim()) {
    throw new FactParseError(text, '事实必须是非空字符串');
  }
  const match = FACT_RE.exec(text);
  if (!match) {
    throw new FactParseError(
      text,
      '只支持 变量(+变量... ) 比较符 数值 的形式，比较符为 =、>=、<=、>、<、!=',
    );
  }
  const [, lhs, op, rhsText] = match;
  const terms = lhs.split('+').map((part) => {
    const name = part.trim();
    if (!IDENT.test(name)) throw new FactParseError(text, `非法变量名 ${name}`);
    return { name, coeff: 1 };
  });
  // 合并同名项（例如 x+x=4）。
  const merged = new Map();
  for (const term of terms) merged.set(term.name, (merged.get(term.name) ?? 0) + term.coeff);
  const normalizedTerms = [...merged.entries()].map(([name, coeff]) => ({ name, coeff }));
  const rhs = Number(rhsText);
  if (!Number.isFinite(rhs)) throw new FactParseError(text, '右侧数值非法');
  return {
    format: 'material-constraint/v1',
    raw: text.trim(),
    terms: normalizedTerms,
    op,
    rhs,
    variables: normalizedTerms.map((t) => t.name),
  };
}

export function canonicalConstraint(constraint) {
  return {
    raw: constraint.raw,
    terms: constraint.terms.map((t) => ({ name: t.name, coeff: t.coeff })),
    op: constraint.op,
    rhs: constraint.rhs,
    variables: constraint.variables ?? constraint.terms.map((t) => t.name),
  };
}

export function constraintVariables(constraint) {
  return constraint.variables ?? constraint.terms.map((term) => term.name);
}

export function constraintLhs(constraint, assignment) {
  return constraint.terms.reduce(
    (sum, term) => sum + term.coeff * (assignment[term.name] ?? 0),
    0,
  );
}

export function constraintHolds(constraint, assignment) {
  const lhs = constraintLhs(constraint, assignment);
  const { op, rhs } = constraint;
  switch (op) {
    case '=':
      return lhs === rhs;
    case '!=':
      return lhs !== rhs;
    case '>':
      return lhs > rhs;
    case '>=':
      return lhs >= rhs;
    case '<':
      return lhs < rhs;
    case '<=':
      return lhs <= rhs;
    default:
      throw new FactParseError(constraint.raw, `未知比较符 ${op}`);
  }
}

function constraintReady(constraint, assignment) {
  return constraintVariables(constraint).every((name) =>
    Object.prototype.hasOwnProperty.call(assignment, name),
  );
}

/**
 * 在离散定义域上枚举满足全部约束的赋值（可能世界）。
 * 带部分约束剪枝与节点上限，返回赋值数组。
 */
export function solve(domains, constraints = [], options = {}) {
  const maxNodes = options.maxNodes ?? 2_000_000;
  const maxSolutions = options.maxSolutions ?? Infinity;
  const variables = Object.keys(domains);
  for (const name of variables) {
    if (!Array.isArray(domains[name]) || domains[name].length === 0) {
      throw new Error(`定义域 ${name} 必须是非空数组`);
    }
  }
  for (const constraint of constraints) {
    for (const name of constraintVariables(constraint)) {
      if (!Object.prototype.hasOwnProperty.call(domains, name)) {
        throw new Error(`事实 ${constraint.raw} 引用了未声明范围的变量 ${name}`);
      }
    }
  }

  const solutions = [];
  const assignment = {};
  let nodes = 0;
  let stopped = false;

  const recurse = (index) => {
    if (stopped) return;
    nodes += 1;
    if (nodes > maxNodes) {
      stopped = true;
      throw new SolveLimitError(maxNodes);
    }
    if (index === variables.length) {
      for (const constraint of constraints) {
        if (!constraintHolds(constraint, assignment)) return;
      }
      solutions.push({ ...assignment });
      if (solutions.length >= maxSolutions) stopped = true;
      return;
    }
    const name = variables[index];
    for (const value of domains[name]) {
      assignment[name] = value;
      // 所有变量都已赋值的约束可以立即剪枝。
      let viable = true;
      for (const constraint of constraints) {
        if (constraintReady(constraint, assignment) && !constraintHolds(constraint, assignment)) {
          viable = false;
          break;
        }
      }
      if (viable) recurse(index + 1);
      if (stopped) return;
    }
    delete assignment[name];
  };

  recurse(0);
  return solutions;
}

export function sortedValues(values) {
  return [...new Set(values)].sort((a, b) => a - b);
}

/**
 * 对一个交付阈值承诺分类：
 * - precise  ：证据把目标变量锁定到唯一值，且该值达标（有精确结论）
 * - minimum  ：所有可能世界都达标，但目标值不止一个（仅能证最低量）
 * - unproven ：存在不达标世界、或证据相互矛盾/为空（确实未证）
 */
export function analyzeCommitment(domains, constraints, variable, threshold) {
  const worlds = solve(domains, constraints);
  if (worlds.length === 0) {
    return {
      variable,
      threshold,
      status: 'unproven',
      kind: 'contradicted',
      possible: [],
      worldCount: 0,
      sufficient: false,
      explanation: `约束集合相互矛盾，没有任何可能世界满足全部事实（阈值 ${variable}>=${threshold} 无法证明）`,
    };
  }
  const possible = sortedValues(worlds.map((w) => w[variable]));
  const allMeet = possible.every((value) => value >= threshold);
  const someMeet = possible.some((value) => value >= threshold);

  if (!allMeet) {
    const below = possible.filter((value) => value < threshold);
    return {
      variable,
      threshold,
      status: 'unproven',
      kind: someMeet ? 'not-guaranteed' : 'contradicts-threshold',
      possible,
      worldCount: worlds.length,
      sufficient: false,
      explanation:
        `证据允许 ${variable} 取 ${possible.join('/')}，其中 ${below.join('/')} 低于阈值 ${threshold}，` +
        '不能保证交付承诺',
    };
  }
  if (possible.length === 1) {
    return {
      variable,
      threshold,
      status: 'precise',
      kind: 'exact-value',
      possible,
      worldCount: worlds.length,
      sufficient: true,
      explanation: `证据精确锁定 ${variable}=${possible[0]}，满足 ${variable}>=${threshold}`,
    };
  }
  return {
    variable,
    threshold,
    status: 'minimum',
    kind: 'lower-bound',
    possible,
    worldCount: worlds.length,
    sufficient: true,
    explanation: `证据只能保证 ${variable}>=${possible[0]}（可能值 ${possible.join('/')}），满足阈值 ${threshold}，但给不出精确份额`,
  };
}

/**
 * 保护项可辨认性分析：在给定事实集合下，每个 protected 变量是否被唯一确定。
 */
export function analyzeDisclosure(domains, protectedVariables, constraints) {
  const worlds = solve(domains, constraints);
  const possible = {};
  const pinned = {};
  for (const name of protectedVariables) {
    const values = worlds.length ? sortedValues(worlds.map((w) => w[name])) : [];
    possible[name] = values;
    if (values.length === 1) pinned[name] = values[0];
  }
  return {
    safe: Object.keys(pinned).length === 0,
    pinned,
    possible,
    worldCount: worlds.length,
    constraints: constraints.map((c) => c.raw),
  };
}

/**
 * 在一组带 id 的事实中，找出“合看后首次/极小化锁定保护项”的 id 集合。
 * 返回所有包含极小（inclusion-minimal）的锁定组合，供编译报告与查验报告解释。
 */
export function findMinimalPinningSets(domains, protectedVariables, factsById, ids) {
  const uniqueIds = [...new Set(ids)];
  const allLeaks = [];
  const total = 2 ** uniqueIds.length;
  for (let mask = 1; mask < total; mask += 1) {
    const subset = uniqueIds.filter((_, index) => (mask >> index) & 1);
    const constraints = subset
      .map((id) => factsById.get(id)?.constraint ?? factsById.get(id))
      .filter((c) => c && c.terms);
    if (constraints.length !== subset.length) continue;
    const audit = analyzeDisclosure(domains, protectedVariables, constraints);
    if (!audit.safe) {
      allLeaks.push({ ids: subset, pinned: audit.pinned, possible: audit.possible });
    }
  }
  return allLeaks.filter((leak) =>
    !allLeaks.some(
      (other) =>
        other !== leak &&
        other.ids.length < leak.ids.length &&
        other.ids.every((id) => leak.ids.includes(id)),
    ),
  );
}

export function constraintKey(constraint) {
  return `${constraint.terms.map((t) => `${t.name}*${t.coeff}`).join('+')}${constraint.op}${constraint.rhs}`;
}
