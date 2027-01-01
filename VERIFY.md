# 待本人驗證清單（Muse 無法代做）

以下項目程式已完成，但需要專案主人在自己的 Windows 電腦上實測，
Muse 這邊的環境驗證不了。驗證前不要宣稱這些已確認可用。

1. **Tauri 桌面版第一次編譯**（Windows）
   - 需要 Rust、Node、WebView2（Windows 11 內建）。
   - 指令：`cd src-tauri && cargo tauri build`（或先 `cargo build`）。
   - 圖示、CSP、設定已補齊；VM 缺 webview 函式庫無法編譯。
2. **Windows ReFS 區塊克隆**（Dev Drive）
   - `src/cow.rs` 已實作 FSCTL_DUPLICATE_EXTENTS_TO_FILE，
     並通過 windows-gnu 目標編譯檢查。
   - 需要在 ReFS/Dev Drive 磁碟區實測 clone_file 回傳
     Reflinked 且內容正確；NTFS 上應自動退回複製。
3. ~~上傳 GitHub~~：2027-01-01 已公開，v0.1.2 已發布。
4. **macOS clonefile**：無 Mac 可測，程式已實作待驗證。
5. **真實 Agent 框架整合**：Python adapter 已用鴨子型別測試，
   真 LangGraph 環境未實測。
6. **Windows 下載警告（SmartScreen）**：未簽章的 .exe 下載/執行時
   Windows 會警告「不明發行者」。零成本解法：專案公開後申請
   SignPath Foundation 免費簽章已於 2027-01-01 申請、收到確認信，審核中；
   或累積下載信譽後警告自然消失。付費簽章憑證違反零成本原則，
   不採用。簽章前不要宣稱「無警告」。
