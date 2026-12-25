import api from './api';

// Trang "Máy chủ và dự phòng": chỉ đọc. Không có lời gọi ghi nào trong tệp này.
export const getTopology = () => api.get('/system/topology', { timeout: 8000 });
