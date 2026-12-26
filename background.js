import { createSlowDownloadService } from './lib/slow-download-service.js';
import {
  BACKGROUND_TARGET,
  createDownloadJobService,
} from './lib/download-job-service.js';

const downloadJobs = createDownloadJobService(chrome);
// MV3 的 Service Worker 不允许 top-level await（即便使用 type: module）。
// 用单一初始化 Promise 保证每条消息都在 storage.session 读取完成后再处理。
const downloadJobsReady = downloadJobs.init().then(() => {
  downloadJobs.attach();
});
downloadJobsReady.catch((error) => {
  console.error('下载任务服务初始化失败', error);
});

const slowDownloadService = createSlowDownloadService(chrome, {
  // 自动接管模式：慢速下载先作为新的 PCL 任务启动，成功后才取消浏览器原下载。
  startDownload: async (request) => {
    await downloadJobsReady;
    return downloadJobs.handleMessage({
      target: BACKGROUND_TARGET,
      type: 'pcl:start',
      request,
    });
  },
});
slowDownloadService.register();
slowDownloadService.ensureAlarm();

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.target === 'pcl-scan-prompt') {
    downloadJobsReady
      .then(() => downloadJobs.handleScanPromptMessage(message, sender))
      .then(
        (result) => sendResponse(result ?? { ok: false, error: '空响应' }),
        (error) =>
          sendResponse({
            ok: false,
            error: error instanceof Error ? error.message : String(error),
          }),
      );
    return true;
  }
  if (!message || message.target !== BACKGROUND_TARGET) return false;
  downloadJobsReady
    .then(() => downloadJobs.handleMessage(message, sender))
    .then(
      (result) => sendResponse(result ?? { ok: false, error: '空响应' }),
      (error) =>
        sendResponse({
          ok: false,
          error: error instanceof Error ? error.message : String(error),
        }),
    );
  return true;
});

chrome.runtime.onInstalled.addListener(() => {
  slowDownloadService.ensureAlarm();
  slowDownloadService.scanNow();
});

chrome.runtime.onStartup.addListener(() => {
  slowDownloadService.ensureAlarm();
  slowDownloadService.scanNow();
});
