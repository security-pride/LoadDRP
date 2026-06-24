/**
 * @name LLM Framework Security Tracking (Pickle & Jinja2)
 * @kind path-problem
 * @problem.severity error
 * @id python/llm-framework-security-tracking
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.ApiGraphs
import MyFlowTracking::PathGraph

module MyFlowConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    // 1. Method parameters of the specified class, including __init__ and get
    exists(Class c, Function f |
      c.getName() = "SingleLLMCallNode" and
      f = c.getAMethod() and
      (f.getName() = "__init__" or f.getName() = "get") and
      source = DataFlow::parameterNode(f.getAnArg())
    )
    or
    // 2. Parameters of the specified global functions
    exists(Function f |
      (f.getName() = "preprocess_chat" or f.getName() = "load_tool") and
      source = DataFlow::parameterNode(f.getAnArg())
    )
  }

  predicate isSink(DataFlow::Node sink) {
    // --- Category A: Jinja2 template render sink ---
    exists(Call call, Attribute attr |
      call.getFunc() = attr and
      attr.getName() = "render" and
      sink.asExpr() = attr.getObject()
    )
    or
    // --- Category B: deserialization and dynamic-execution sinks (Pickle, YAML, Importlib, Eval) ---
    exists(DataFlow::CallCfgNode call, string mod, string method |
      (
        mod = "pickle" and (method = "load" or method = "loads") or
        mod = "yaml" and method = "load" or
        mod = "importlib" and method = "import_module"
      ) and
      call = API::moduleImport(mod).getMember(method).getACall() and
      sink = call.getArg(0)
    )
    or
    // Eval Sink
    exists(Call call |
      call.getFunc().(Name).getId() = "eval" and
      sink.asExpr() = call.getArg(0)
    )
  }

  predicate isAdditionalFlowStep(DataFlow::Node nodeFrom, DataFlow::Node nodeTo) {
    // Step 1: Jinja2 template construction flow (Template instantiation)
    exists(DataFlow::CallCfgNode call |
      (
        call = API::moduleImport("jinja2").getMember("Template").getACall() or
        call = API::moduleImport("jinja2").getMember("Environment").getReturn().getMember("from_string").getACall() or
        call = API::moduleImport("jinja2").getMember("Environment").getReturn().getMember("get_template").getACall()
      ) and
      nodeFrom = call.getArg(0) and
      nodeTo = call
    )
    or
    // Step 2: file operation flow (open(path) -> file_object)
    exists(DataFlow::CallCfgNode call |
      call = API::builtin("open").getACall() and
      nodeFrom = call.getArg(0) and
      nodeTo = call
    )
  }
}

module MyFlowTracking = TaintTracking::Global<MyFlowConfig>;

from MyFlowTracking::PathNode source, MyFlowTracking::PathNode sink
where MyFlowTracking::flowPath(source, sink)
select sink.getNode(), source, sink, "Potential untrusted input reaching sensitive sink ($@).", source.getNode(), "user input"