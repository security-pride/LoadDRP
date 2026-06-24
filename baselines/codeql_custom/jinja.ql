/**
 * @name Pickle Taint Tracking
 * @kind path-problem
 * @problem.severity error
 * @id python/example/pickle-tracking
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.ApiGraphs
import MyFlowTracking::PathGraph

module MyFlowConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) {
    // Branch 1: method parameters of the specified class
    exists(Class c, Function f |
      c.getName() = "SingleLLMCallNode" and
      f = c.getAMethod() and
      f.getName() = "__init__" and
      source = DataFlow::parameterNode(f.getAnArg())
    )
    or
    // Branch 2: global function parameters outside classes, or any function with this name
    exists(Function f |
      f.getName() = "preprocess_chat" and
      source = DataFlow::parameterNode(f.getAnArg())
    )
  }

// Actual sink: the object on which .render() is called, namely the Template instance
  predicate isSink(DataFlow::Node sink) {
    exists(Call call, Attribute attr |
      // Locate obj.render() calls
      call.getFunc() = attr and
      attr.getName() = "render" and
      // The sink expression is attr.getObject(), namely 'obj'
      sink.asExpr() = attr.getObject()
    )
  }
  // Key step: manually connect flow from the string argument to the generated template object
  predicate isAdditionalFlowStep(DataFlow::Node nodeFrom, DataFlow::Node nodeTo) {
    exists(DataFlow::CallCfgNode call |
      (
        // Case 1: Template(tainted input) -> template object
        call = API::moduleImport("jinja2").getMember("Template").getACall() or
        // Case 2: env.from_string(tainted input) -> template object
        call = API::moduleImport("jinja2").getMember("Environment").getReturn().getMember("from_string").getACall() or
        // Case 3: env.get_template(tainted input) -> template object
        call = API::moduleImport("jinja2").getMember("Environment").getReturn().getMember("get_template").getACall()
      ) and
      nodeFrom = call.getArg(0) and
      nodeTo = call
    )
  }
}

module MyFlowTracking = TaintTracking::Global<MyFlowConfig>;

from MyFlowTracking::PathNode source, MyFlowTracking::PathNode sink
where MyFlowTracking::flowPath(source, sink)
select sink.getNode(), source, sink, "Potential untrusted deserialization from $@.", source.getNode(), "user input"