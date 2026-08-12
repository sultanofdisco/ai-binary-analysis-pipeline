# Ghidra Jython post-script. Arguments: functions.jsonl callgraph.json
#@category BinaryAnalysis

import json

from ghidra.app.decompiler import DecompInterface
from ghidra.framework import Application
from ghidra.util.task import ConsoleTaskMonitor


args = getScriptArgs()
if len(args) != 2:
    raise ValueError("Expected functions.jsonl and callgraph.json paths")

functions_path, graph_path = args
monitor = ConsoleTaskMonitor()
decompiler = DecompInterface()
decompiler.openProgram(currentProgram)
listing = currentProgram.getListing()
manager = currentProgram.getFunctionManager()
references = currentProgram.getReferenceManager()
nodes = []
edges = []

with open(functions_path, "w") as output:
    iterator = manager.getFunctions(True)
    while iterator.hasNext():
        function = iterator.next()
        entry = function.getEntryPoint()
        address = str(entry)
        function_id = "fn_" + address.replace("0x", "").replace(":", "_")
        callers = []
        callees = []
        imports_used = []

        refs_to = references.getReferencesTo(entry)
        for ref in refs_to:
            if ref.getReferenceType().isCall():
                caller = manager.getFunctionContaining(ref.getFromAddress())
                if caller:
                    callers.append("fn_" + str(caller.getEntryPoint()).replace("0x", "").replace(":", "_"))

        body_iter = listing.getInstructions(function.getBody(), True)
        while body_iter.hasNext():
            instruction = body_iter.next()
            for ref in instruction.getReferencesFrom():
                if ref.getReferenceType().isCall():
                    callee = manager.getFunctionAt(ref.getToAddress())
                    if callee:
                        callee_id = "fn_" + str(callee.getEntryPoint()).replace("0x", "").replace(":", "_")
                        callees.append(callee_id)
                        edges.append({"from": function_id, "to": callee_id, "type": "call"})
                        if callee.isExternal():
                            imports_used.append(callee.getName())

        code = ""
        warnings = []
        try:
            result = decompiler.decompileFunction(function, 60, monitor)
            if result.decompileCompleted() and result.getDecompiledFunction():
                code = result.getDecompiledFunction().getC()
            else:
                warnings.append(result.getErrorMessage())
        except Exception as exc:
            warnings.append(str(exc))

        record = {
            "function_id": function_id,
            "address": address,
            "name": function.getName(),
            "size": int(function.getBody().getNumAddresses()),
            "signature": str(function.getSignature()),
            "decompiled_code": code,
            "callers": sorted(set(callers)),
            "callees": sorted(set(callees)),
            "referenced_strings": [],
            "imports_used": sorted(set(imports_used)),
            "basic_block_count": None,
            "indirect_calls": [],
            "decompiler_warnings": warnings,
            "source": {
                "binary_sha256": None,
                "ghidra_version": str(Application.getApplicationVersion()),
                "program_base": str(currentProgram.getImageBase())
            }
        }
        nodes.append({"function_id": function_id, "address": address, "name": function.getName()})
        output.write(json.dumps(record) + "\n")

with open(graph_path, "w") as graph_output:
    graph_output.write(json.dumps({"nodes": nodes, "edges": edges, "warnings": []}, indent=2))

decompiler.dispose()
