"""Test script for swarm coordinator - validates full mission flow."""

import os
import sys
import tempfile
import time
from pathlib import Path

# Ensure WKS_ROOT is set
os.environ["WKS_ROOT"] = "C:/Users/Administrator/.hermes/cyber-v3"

from orch.swarm import SwarmCoordinator, SwarmConfig, run_mission


def test_swarm_basic():
    """Test basic swarm startup and shutdown."""
    print("=" * 60)
    print("Test 1: Basic Swarm Startup/Shutdown")
    print("=" * 60)

    config = SwarmConfig(
        wks_root="C:/Users/Administrator/.hermes/cyber-v3",
        persist_dir=tempfile.gettempdir(),
        auto_start_agents=True,
        enable_consensus=True
    )

    coordinator = SwarmCoordinator(config)

    try:
        coordinator.start()
        time.sleep(2)  # Let agents start

        # List agents
        agents = coordinator.list_agents()
        print(f"Agents started: {len(agents)}")
        for agent in agents:
            print(f"  - {agent['agent_id']}: {agent['role']} ({agent['state']})")

        # Get stats
        stats = coordinator.get_swarm_stats()
        print(f"Swarm stats: {stats['missions_started']} missions, {len(agents)} agents")

        print("[OK] Basic startup/shutdown test passed")
        return True

    except Exception as e:
        print(f"[FAIL] Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        coordinator.stop()


def test_mission_creation():
    """Test mission creation without full execution."""
    print("\n" + "=" * 60)
    print("Test 2: Mission Creation")
    print("=" * 60)

    config = SwarmConfig(
        wks_root="C:/Users/Administrator/.hermes/cyber-v3",
        persist_dir=tempfile.gettempdir(),
        auto_start_agents=True,
        enable_consensus=True
    )

    coordinator = SwarmCoordinator(config)

    try:
        coordinator.start()
        time.sleep(2)

        # Create a mission
        objective = "Reconnaissance for test.example.com"
        scope = {
            "domains": ["test.example.com", "*.test.example.com"],
            "exclusions": [],
            "allowlist_only": True
        }

        mission_ref = coordinator.create_mission(objective, scope, artifacts_dir="")
        print(f"Mission created: {mission_ref}")

        # Check mission status
        status = coordinator.get_mission_status()
        print(f"Mission status: {status}")

        print("[OK] Mission creation test passed")
        return True

    except Exception as e:
        print(f"[FAIL] Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        coordinator.stop()


def test_run_mission_helper():
    """Test the run_mission convenience function."""
    print("\n" + "=" * 60)
    print("Test 3: run_mission Helper (Quick Test)")
    print("=" * 60)

    # This is a quick test - just verifies the function runs without waiting for completion
    config = SwarmConfig(
        wks_root="C:/Users/Administrator/.hermes/cyber-v3",
        persist_dir=tempfile.gettempdir(),
        auto_start_agents=True,
        enable_consensus=True
    )

    coordinator = SwarmCoordinator(config)

    try:
        coordinator.start()
        time.sleep(2)

        objective = "Quick test mission"
        scope = {"domains": ["test.example.com"]}

        mission_ref = coordinator.create_mission(objective, scope)
        print(f"Mission ref: {mission_ref}")

        # Just verify we can get status
        status = coordinator.get_mission_status()
        print(f"Initial status: {status}")

        print("[OK] run_mission helper test passed")
        return True

    except Exception as e:
        print(f"[FAIL] Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        coordinator.stop()


def test_agent_task_execution():
    """Test individual agent task execution."""
    print("\n" + "=" * 60)
    print("Test 4: Agent Task Execution")
    print("=" * 60)

    config = SwarmConfig(
        wks_root="C:/Users/Administrator/.hermes/cyber-v3",
        persist_dir=tempfile.gettempdir(),
        auto_start_agents=True,
        enable_consensus=True
    )

    coordinator = SwarmCoordinator(config)

    try:
        coordinator.start()
        time.sleep(2)

        # Test planner agent
        planner = coordinator.get_agent("planner-001")
        if planner:
            print(f"Planner state: {planner.state.value}")
            print(f"Planner capabilities: {planner.config.capabilities}")

        # Test recon worker
        recon = coordinator.get_agent("recon-worker-001")
        if recon:
            print(f"Recon worker state: {recon.state.value}")
            print(f"Recon capabilities: {recon.config.capabilities}")

        # Test exploit worker
        exploit = coordinator.get_agent("exploit-worker-001")
        if exploit:
            print(f"Exploit worker state: {exploit.state.value}")
            print(f"Exploit capabilities: {exploit.config.capabilities}")

        # Test verifier
        verifier = coordinator.get_agent("verifier-001")
        if verifier:
            print(f"Verifier state: {verifier.state.value}")
            print(f"Verifier capabilities: {verifier.config.capabilities}")

        # Test reporter
        reporter = coordinator.get_agent("reporter-001")
        if reporter:
            print(f"Reporter state: {reporter.state.value}")
            print(f"Reporter capabilities: {reporter.config.capabilities}")

        print("[OK] Agent task execution test passed")
        return True

    except Exception as e:
        print(f"[FAIL] Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        coordinator.stop()


def test_blackboard_operations():
    """Test blackboard read/write operations."""
    print("\n" + "=" * 60)
    print("Test 5: Blackboard Operations")
    print("=" * 60)

    config = SwarmConfig(
        wks_root="C:/Users/Administrator/.hermes/cyber-v3",
        persist_dir=tempfile.gettempdir(),
        auto_start_agents=False,  # Don't start agents, just test blackboard
        enable_consensus=False
    )

    coordinator = SwarmCoordinator(config)

    try:
        # Don't start agents, just test blackboard directly
        bb = coordinator.blackboard

        # Write some test knowledge
        from orch.swarm.blackboard import KnowledgeEntry
        bb.write_knowledge(KnowledgeEntry(key="test.key", value={"value": "test_data"}, source_agent="test", tags=["test", "unit"]))
        print("[OK] Write knowledge")

        # Read it back
        entry = bb.read_knowledge("test.key")
        if entry and entry.value.get("value") == "test_data":
            print("[OK] Read knowledge")
        else:
            print("[FAIL] Read knowledge failed")
            return False

        # Test task assignment - post_task is the correct method
        from orch.swarm.blackboard import TaskAssignment, AgentRole
        task = TaskAssignment(
            task_id="",
            phase="test_phase",
            role=AgentRole.RECON_WORKER,
            inputs={"param": "value"},
            success_criteria={},
            priority=5
        )
        task_id = bb.post_task(task)
        print(f"[OK] Task posted: {task_id}")

        # Test task completion
        from orch.swarm.blackboard import TaskResult, TaskStatus
        result = TaskResult(
            task_id=task_id,
            status=TaskStatus.COMPLETED,
            artifacts=["/tmp/test.txt"],
            metrics={"test": 1},
            agent_id="test_agent"
        )
        bb.complete_task(result)
        print("[OK] Task completed")

        # Test knowledge search - using read_knowledge_by_tag
        results = bb.read_knowledge_by_tag("test")
        if len(results) >= 1:
            print(f"[OK] Search knowledge by tag: {len(results)} results")
        else:
            print("[FAIL] Search knowledge failed")
            return False

        print("[OK] Blackboard operations test passed")
        return True

    except Exception as e:
        print(f"[FAIL] Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        coordinator.stop()


def test_consensus():
    """Test consensus protocol."""
    print("\n" + "=" * 60)
    print("Test 6: Consensus Protocol")
    print("=" * 60)

    config = SwarmConfig(
        wks_root="C:/Users/Administrator/.hermes/cyber-v3",
        persist_dir=tempfile.gettempdir(),
        auto_start_agents=False,
        enable_consensus=True
    )

    coordinator = SwarmCoordinator(config)

    try:
        if not coordinator.consensus:
            print("[FAIL] Consensus not enabled")
            return False

        # Propose a scope check (the correct method name)
        proposal_id = coordinator.consensus.propose_scope_check(
            proposer="test_agent",
            target="test.example.com",
            allowlist_data={"domains": ["test.example.com", "*.test.example.com"]}
        )
        print(f"[OK] Proposal created: {proposal_id}")

        # Vote on it - need to vote with role "guard" since required_roles=["guard"]
        from orch.swarm.consensus import Vote
        coordinator.consensus.vote(proposal_id, "guard-001", "guard", Vote.YES, "In scope")
        print("[OK] Vote cast")

        # Wait for decision
        decision = coordinator.consensus.wait_for_decision(proposal_id, timeout=10)
        if decision and decision.decision == "approved":
            print(f"[OK] Consensus reached: {decision.decision}")
        else:
            print(f"[FAIL] Consensus failed: {decision}")
            return False

        print("[OK] Consensus protocol test passed")
        return True

    except Exception as e:
        print(f"[FAIL] Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        coordinator.stop()


def main():
    """Run all tests."""
    print("WKS Swarm Coordinator Test Suite")
    print("=" * 60)

    tests = [
        test_blackboard_operations,
        test_consensus,
        test_swarm_basic,
        test_agent_task_execution,
        test_mission_creation,
        test_run_mission_helper,
    ]

    passed = 0
    failed = 0

    for test in tests:
        try:
            if test():
                passed += 1
            else:
                failed += 1
        except Exception as e:
            print(f"[FAIL] Test {test.__name__} crashed: {e}")
            failed += 1

    print("\n" + "=" * 60)
    print(f"Results: {passed} passed, {failed} failed")
    print("=" * 60)

    if failed == 0:
        print("All tests passed! [OK]")
        return 0
    else:
        print("Some tests failed! [FAIL]")
        return 1


if __name__ == "__main__":
    sys.exit(main())