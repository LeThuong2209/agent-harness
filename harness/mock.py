import copy
from harness.adapter import AgentAdapter

class MockAgent(AgentAdapter):
    """Agent giả chạy theo kịch bản.

    script là list các lượt (mỗi lượt là giá trị trả về của một lần receive),
    hoặc hàm (message, context) -> giá trị trả về. Giá trị trả về không bị
    kiểm tra để giả được agent gửi dữ liệu sai hoặc độc hại.
    """

    def __init__(self, script):
        if callable(script):
            self._script = script
            self._turns = None
        elif isinstance(script, list):
            self._script = None
            self._turns = copy.deepcopy(script)
        else:
            raise TypeError(f"script must be a list or a callable, got {type(script).__name__}")
        self._next = 0
        self.received = []

    def receive(self, message, context):
        self.received.append((message, context))
        if self._script is not None:
            return self._script(message, context)
        if self._next >= len(self._turns):
            return []
        turn = self._turns[self._next]
        self._next += 1
        return turn
