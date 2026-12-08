from abc import ABC, abstractmethod
from dataclasses import dataclass
from harness.roles import Role

@dataclass(frozen=True)
class AgentContext:
    agent_id: str
    role: Role
    task_id: str
    tainted: bool = False

class AgentAdapter(ABC):
    @abstractmethod
    def receive(self, message, context):
        """Nhận một Message, trả về list dữ liệu thô (dict) agent đề xuất.

        Adapter không thực thi gì. Dữ liệu trả về chưa được tin: bus phải
        đưa qua parse_agent_output trước khi dùng.
        """
