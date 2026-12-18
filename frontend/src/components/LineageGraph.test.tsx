import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { LineageGraph } from './LineageGraph'
import type { LineageGraph as LineageGraphData, LineageNode } from '../types/lineage'

function makeNode(overrides: Partial<LineageNode> & { id: string }): LineageNode {
  return {
    type: 'proof',
    label: `Node ${overrides.id}`,
    metadata: {},
    timestamp: 1_700_000_000,
    status: 'active',
    childrenIds: [],
    ...overrides,
  }
}

function makeGraph(nodes: LineageNode[], rootId = nodes[0]?.id ?? ''): LineageGraphData {
  return {
    nodes: new Map(nodes.map((node) => [node.id, node])),
    edges: [],
    rootId,
    version: '1.0.0',
    integrityHash: 'sha256-synthetic-fixture',
  }
}

describe('LineageGraph', () => {
  it('renders active and expired nodes and filters out malformed or revoked nodes', () => {
    const graph = makeGraph([
      makeNode({ id: 'root', label: 'Root Proof', status: 'active', hash: 'abcdef1234567890' }),
      makeNode({ id: 'exp', label: 'Expired Artifact', type: 'artifact', status: 'expired' }),
      makeNode({ id: 'rev', label: 'Revoked Proof', status: 'revoked' }),
      makeNode({ id: 'bad', label: 'Malformed Proof', status: 'malformed' }),
    ])

    render(<LineageGraph graph={graph} />)

    expect(screen.getByRole('tree', { name: 'Lineage graph' })).toBeInTheDocument()
    expect(screen.getByText('Root Proof')).toBeInTheDocument()
    expect(screen.getByText('abcdef12...')).toBeInTheDocument()
    expect(screen.getByText('Expired Artifact')).toBeInTheDocument()
    expect(screen.getByText('Expired')).toBeInTheDocument()
    expect(screen.queryByText('Revoked Proof')).not.toBeInTheDocument()
    expect(screen.queryByText('Malformed Proof')).not.toBeInTheDocument()
  })

  it('invokes onNodeClick on pointer click and keyboard Enter or Space', () => {
    const onNodeClick = vi.fn()
    const graph = makeGraph([makeNode({ id: 'n1', label: 'Clickable Node' })])

    render(<LineageGraph graph={graph} onNodeClick={onNodeClick} />)

    const nodeButton = screen.getByRole('button', { name: 'Lineage node: Clickable Node' })
    fireEvent.click(nodeButton)
    fireEvent.keyDown(nodeButton, { key: 'Enter' })
    fireEvent.keyDown(nodeButton, { key: ' ' })

    expect(onNodeClick).toHaveBeenCalledTimes(3)
    expect(onNodeClick).toHaveBeenCalledWith('n1')
  })

  it('fails closed with an alert when the graph structure is invalid', () => {
    const invalidGraph = {
      nodes: new Map<string, LineageNode>(),
      edges: [],
      rootId: '',
      version: '1.0.0',
      integrityHash: '',
    }

    render(<LineageGraph graph={invalidGraph} />)

    const alert = screen.getByRole('alert')
    expect(alert).toHaveTextContent('Invalid lineage graph structure')
    expect(alert).toHaveTextContent('No sensitive data has been exposed.')
  })
})
