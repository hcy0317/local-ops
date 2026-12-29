/* 每个编辑器独立持有草稿及异步请求序号，关闭重开时序号不可复用。 */
export function createFormDraftStore() {
  return {
    editingAppId: null,
    editingAppOriginal: null,
    appSaving: false,
    pendingIcon: null,      // { blob, type, url }
    selectedGlyph: null,    // 选中的 Lucide 图标名
    removeStoredIcon: false, // 仅在保存成功后删除，取消编辑不触碰后端
    pendingAttach: null,     // 从服务监控添加时待认领的来源进程信息
    detectingProject: false, // 认领流程必须等项目命令识别完成后再允许保存
    selectedCommandSpec: null,
    selectedCompatibility: null,
    commandParseMode: null,  // 'text' | 'context' | null
    scheduledTaskRows: [],
    dockerResourceRows: [],
    detectRequestSeq: 0,
    detectedPortValue: null,
  };
}
