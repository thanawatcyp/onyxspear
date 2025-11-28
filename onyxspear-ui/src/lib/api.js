import axios from 'axios';

const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3000/api';

const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 10000, // 10 seconds timeout
});

// Add response interceptor for better error handling
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.code === 'ECONNABORTED' || error.code === 'ERR_NETWORK') {
      console.warn('API request timeout or network error, but continuing...');
      // Don't throw error, return empty data
      return Promise.resolve({ data: { tasks: [], success: false } });
    }
    return Promise.reject(error);
  }
);

// Task APIs
export const taskAPI = {
  // Create a new task
  // scanMode: 'simple' (default) or 'comprehensive'
  createTask: async (target, modules, scanMode = 'simple') => {
    const response = await api.post('/tasks', {
      target,
      modules,
      scan_mode: scanMode,
    });
    return response.data;
  },

  // Get all tasks with pagination
  getAllTasks: async (page = 1, pageSize = 10) => {
    const response = await api.get('/tasks', {
      params: { page, page_size: pageSize },
    });
    // Backend returns { success, tasks, page, page_size }
    return response.data.tasks || [];
  },

  // Get a single task by ID
  getTaskById: async (id) => {
    const response = await api.get(`/tasks/${id}`);
    // Backend returns { success, task }
    return response.data.task;
  },

  // Get queue status
  getQueueStatus: async () => {
    const response = await api.get('/queue/status');
    // Backend returns { success, status }
    return response.data.status;
  },

  // Health check
  healthCheck: async () => {
    const response = await api.get('/health');
    return response.data;
  },
};

export default api;
