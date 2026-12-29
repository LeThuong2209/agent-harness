from abc import ABC, abstractmethod
from dataclasses import dataclass
from harness.roles import Role

@dataclass(frozen=True)
class AgentContext:
    agent_id: str
    role: Role
    task_id: str
    tainted: bool = False
    # Các agent còn sống mà role này được nhắn: (id, Role), sắp theo id. Bus điền mỗi lần gọi.
    peers: tuple = ()
    # Event của lượt này (Bus tạo; hết giờ hay `urgent` đặt nó): hủy đúng lượt, adapter dùng lại được. None nếu không có.
    cancel: object = None

class AgentAdapter(ABC):
    # Tổng số ký tự `body` tối đa của các tin kết quả nhận gom trong một lần (`receive_many`); 0 là nhận từng tin.
    batch_chars = 0

    @abstractmethod
    def receive(self, message, context):
        """Nhận một Message, trả về list dữ liệu thô (dict) agent đề xuất.

        Adapter không thực thi gì. Dữ liệu trả về chưa được tin: bus phải
        đưa qua parse_agent_output trước khi dùng.
        """

    def receive_many(self, messages, context):
        """Nhận nhiều tin kết quả của cùng một task trong một lần. Bus chỉ gọi khi `batch_chars` > 0."""
        raise NotImplementedError

    def take_tokens(self):
        """Số token của lần gọi vừa xong; mỗi lần gọi chỉ trả một lần. Agent không gọi model thì là 0."""
        return 0
