/**
 * Which table is a partition of which, in any schema. A partition is a table of its own (own Row Level
 * Security switch, policies and grants), but PostgreSQL drops it with its parent, CASCADE or not — while
 * renaming or moving the parent leaves it where it is.
 */

interface RelationName {
  readonly schema: string;
  readonly name: string;
}

interface TableNode {
  schema: string;
  name: string;
  parent?: TableNode | undefined;
  readonly partitions: Set<TableNode>;
}

const keyOf = ({ schema, name }: RelationName): string => `${schema}\x00${name}`;

export class PartitionTree {
  private readonly nodes = new Map<string, TableNode>();

  attach(parent: RelationName, partition: RelationName): void {
    this.detach(partition);
    const child = this.node(partition);
    child.parent = this.node(parent);
    child.parent.partitions.add(child);
  }

  detach(partition: RelationName): void {
    const node = this.nodes.get(keyOf(partition));
    node?.parent?.partitions.delete(node);
    if (node) {
      node.parent = undefined;
    }
  }

  /** `from` was renamed, or moved to another schema: its partitions and its parent stay its own. */
  move(from: RelationName, to: RelationName): void {
    if (keyOf(from) === keyOf(to)) {
      return;
    }
    this.detach(to); // whatever had that name is gone: PostgreSQL would have rejected the move
    const node = this.nodes.get(keyOf(from));
    this.nodes.delete(keyOf(from));
    if (node) {
      node.schema = to.schema;
      node.name = to.name;
      this.nodes.set(keyOf(to), node);
    }
  }

  /** Forget a dropped table. Returns the partitions dropped with it, and theirs. */
  drop(table: RelationName): RelationName[] {
    this.detach(table);
    const root = this.nodes.get(keyOf(table));
    // A Set grows while it is walked, and ends on the cycle a misread history could leave.
    const dropped = new Set(root ? [root] : []);
    for (const node of dropped) {
      for (const partition of node.partitions) {
        dropped.add(partition);
      }
      this.nodes.delete(keyOf(node));
    }
    return [...dropped].slice(1);
  }

  parentOf(table: RelationName): RelationName | undefined {
    return this.nodes.get(keyOf(table))?.parent;
  }

  /** Every table of `schema` that is, or was, part of a partitioned table. */
  inSchema(schema: string): RelationName[] {
    return [...this.nodes.values()].filter((node) => node.schema === schema);
  }

  private node({ schema, name }: RelationName): TableNode {
    const key = keyOf({ schema, name });
    const node = this.nodes.get(key) ?? { schema, name, partitions: new Set() };
    this.nodes.set(key, node);
    return node;
  }
}
