"""Store Piper's large float32 initializers as float16, then cast back inside the graph."""

import sys

import onnx
import numpy as np
from onnx import TensorProto, helper, numpy_helper

source, destination = sys.argv[1:]
model = onnx.load(source)
graph = model.graph
weights, casts = [], []
for init in graph.initializer:
    if init.data_type == TensorProto.FLOAT and int(np.prod(init.dims or [1])) >= 1024:
        packed_name = init.name + "_fp16"
        packed = numpy_helper.to_array(init).astype(np.float16)
        weights.append(numpy_helper.from_array(packed, packed_name))
        casts.append(helper.make_node("Cast", [packed_name], [init.name], to=TensorProto.FLOAT, name=init.name + "_cast"))
    else:
        weights.append(init)
del graph.initializer[:]
graph.initializer.extend(weights)
nodes = list(graph.node)
del graph.node[:]
graph.node.extend(casts + nodes)
onnx.save(model, destination)
print("converted", len(casts), "initializers")
