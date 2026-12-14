import { ChevronDown, ChevronRight, Code2, Cpu, FileCode, FileText, Folder } from 'lucide-react';
import React, { useState } from 'react';
import type { WorkspaceTreeNode } from '../../core/workspace/project-explorer.js';

interface FileTreeProps {
  nodes: WorkspaceTreeNode[];
  selectedPath?: string;
  onSelectFile: (relativePath: string) => void;
  onLoadDirectory?: (relativePath: string) => Promise<WorkspaceTreeNode[]>;
}

function fileIcon(node: WorkspaceTreeNode) {
  if (node.category === 'native-c') return <Cpu size={14} color="#a78bfa" />;
  if (node.category === 'java') return <Code2 size={14} color="#38bdf8" />;
  if (node.category === 'manifest-gradle' || node.category === 'resources') {
    return <FileCode size={14} color="#f59e0b" />;
  }
  return <FileText size={14} color="#94a3b8" />;
}

const TreeNodeRow: React.FC<{
  node: WorkspaceTreeNode;
  depth: number;
  selectedPath?: string;
  onSelectFile: (relativePath: string) => void;
  onLoadDirectory?: (relativePath: string) => Promise<WorkspaceTreeNode[]>;
}> = ({ node, depth, selectedPath, onSelectFile, onLoadDirectory }) => {
  // Start lazy directories collapsed so clicking once triggers onLoadDirectory cleanly
  const [expanded, setExpanded] = useState(Boolean(node.children && depth < 1));
  const [lazyChildren, setLazyChildren] = useState<WorkspaceTreeNode[] | null>(null);
  const [loading, setLoading] = useState(false);

  const children = node.children ?? lazyChildren;

  const handleToggleDir = async () => {
    const next = !expanded;
    setExpanded(next);
    if (next && !children && onLoadDirectory) {
      setLoading(true);
      try {
        const loaded = await onLoadDirectory(node.relativePath);
        setLazyChildren(loaded);
      } finally {
        setLoading(false);
      }
    }
  };

  if (node.isDirectory) {
    return (
      <div>
        <div
          className="tree-row"
          style={{ paddingLeft: `${depth * 13 + 6}px` }}
          onClick={handleToggleDir}
        >
          {expanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
          <Folder size={14} color="#fbbf24" />
          <span>{node.name}</span>
          {loading && <span style={{ fontSize: 10, color: 'var(--text-muted)' }}>...</span>}
        </div>
        {expanded &&
          children?.map((child) => (
            <TreeNodeRow
              key={child.relativePath}
              node={child}
              depth={depth + 1}
              selectedPath={selectedPath}
              onSelectFile={onSelectFile}
              onLoadDirectory={onLoadDirectory}
            />
          ))}
      </div>
    );
  }

  return (
    <div
      className={`tree-row ${selectedPath === node.relativePath ? 'selected' : ''}`}
      style={{ paddingLeft: `${depth * 13 + 18}px` }}
      onClick={() => onSelectFile(node.relativePath)}
      title={node.relativePath}
    >
      {fileIcon(node)}
      <span>{node.name}</span>
    </div>
  );
};

export const FileTree: React.FC<FileTreeProps> = ({
  nodes,
  selectedPath,
  onSelectFile,
  onLoadDirectory,
}) => {
  if (nodes.length === 0) {
    return (
      <div className="empty-state" style={{ padding: 16 }}>
        <span>No reversed workspace loaded yet.</span>
      </div>
    );
  }

  return (
    <div>
      {nodes.map((node) => (
        <TreeNodeRow
          key={node.relativePath}
          node={node}
          depth={0}
          selectedPath={selectedPath}
          onSelectFile={onSelectFile}
          onLoadDirectory={onLoadDirectory}
        />
      ))}
    </div>
  );
};
