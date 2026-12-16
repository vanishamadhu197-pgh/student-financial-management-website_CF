/**
 * Student Financial Management (FinMate v6.0 — Encrypted Per-User Multi-Page App)
 * Uses AES-256-GCM encrypted per-UID storage, masked PII display, XSS-safe DOM event delegation,
 * and strict zero cross-account sharing.
 */

window.initApp = async function(currentUser) {
  // Resolve opaque per-user storage keys via Auth
  const _userKeys = await Auth.getUserDataKeys(currentUser);
  const PROFILE_KEY      = _userKeys.profileKey;
  const TRANSACTIONS_KEY = _userKeys.transactionsKey;
  const CURRENCY_KEY     = _userKeys.currencyKey;

  // Mask personal details in sidebar/header so full PII isn't shown on every screen
  const maskedEmail = Auth.maskEmail(currentUser.email);
  const maskedStuId = Auth.maskStudentId(currentUser.studentId);

  const displayUserEmailEl = document.getElementById('displayUserEmail');
  if (displayUserEmailEl) displayUserEmailEl.textContent = maskedEmail;

  const displayStudentRoleEl = document.getElementById('displayStudentRole');
  if (displayStudentRoleEl) displayStudentRoleEl.textContent = `ID #${maskedStuId}`;

  const sidebarStudentName = document.getElementById('sidebarStudentName');
  const sidebarUserEmail = document.getElementById('sidebarUserEmail');
  const sidebarAvatar = document.getElementById('sidebarAvatar');
  if (sidebarStudentName) sidebarStudentName.textContent = currentUser.fullName || 'Student';
  if (sidebarUserEmail) sidebarUserEmail.textContent = maskedEmail;

  // Currency definitions & rates relative to USD ($)
  const CURRENCIES = {
    USD: { symbol: '$', rate: 1.0, decimals: 2, name: 'US Dollar' },
    EUR: { symbol: '€', rate: 0.92, decimals: 2, name: 'Euro' },
    GBP: { symbol: '£', rate: 0.79, decimals: 2, name: 'British Pound' },
    INR: { symbol: '₹', rate: 83.25, decimals: 2, name: 'Indian Rupee' },
    CAD: { symbol: 'CA$', rate: 1.36, decimals: 2, name: 'Canadian Dollar' },
    AUD: { symbol: 'AU$', rate: 1.52, decimals: 2, name: 'Australian Dollar' },
    JPY: { symbol: '¥', rate: 155.40, decimals: 0, name: 'Japanese Yen' },
    SGD: { symbol: 'S$', rate: 1.35, decimals: 2, name: 'Singapore Dollar' },
    AED: { symbol: 'AED ', rate: 3.67, decimals: 2, name: 'UAE Dirham' }
  };

  const INR_RATE = CURRENCIES.INR.rate;
  const todayFormatted = new Date().toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });

  // Clean personal initial profile for every new user (zero shared demo amounts or fake details)
  const cleanDefaultProfile = {
    studentName: currentUser.fullName || 'Student',
    university: '',
    enteredBalanceUSD: 0,
    currentBalanceUSD: 0,
    monthlyBudgetUSD: 2000 / INR_RATE,
    tuitionUSD: 0,
    savingsGoalUSD: 0,
    savingsCurrentUSD: 0
  };

  // Optional sample preset profile & transactions (only loaded when user explicitly clicks "Load Sample Spends")
  const sampleProfile = {
    studentName: currentUser.fullName || 'Student',
    university: '',
    enteredBalanceUSD: 1000 / INR_RATE,
    currentBalanceUSD: (1000 - 78) / INR_RATE,
    monthlyBudgetUSD: 2000 / INR_RATE,
    tuitionUSD: 1250 / INR_RATE,
    savingsGoalUSD: 5000 / INR_RATE,
    savingsCurrentUSD: 1500 / INR_RATE
  };

  const sampleTransactions = [
    { id: 1, desc: 'Bus', category: 'Transport', date: todayFormatted, amountUSD: 13 / INR_RATE, type: 'expense' },
    { id: 2, desc: 'Tea', category: 'Snacks & Things', date: todayFormatted, amountUSD: 15 / INR_RATE, type: 'expense' },
    { id: 3, desc: 'Things', category: 'Snacks & Things', date: todayFormatted, amountUSD: 50 / INR_RATE, type: 'expense' }
  ];

  // Load encrypted profile, transactions, and currency strictly from this user's UID vault
  let profile = Object.assign({}, cleanDefaultProfile);
  const loadedProfile = await Auth.loadEncryptedItem(PROFILE_KEY, currentUser);
  if (loadedProfile && typeof loadedProfile === 'object') {
    profile = Object.assign(profile, loadedProfile);
  }

  const loadedTransactions = await Auth.loadEncryptedItem(TRANSACTIONS_KEY, currentUser);
  const transactions = Array.isArray(loadedTransactions) ? loadedTransactions : [];

  let savedCurrency = 'INR';
  const loadedCurrency = await Auth.loadEncryptedItem(CURRENCY_KEY, currentUser);
  if (typeof loadedCurrency === 'string' && CURRENCIES[loadedCurrency]) {
    savedCurrency = loadedCurrency;
  }

  // Check URL query param for initial search query
  let initialSearch = '';
  try {
    if (typeof window !== 'undefined' && window.location && window.location.search) {
      const params = new URLSearchParams(window.location.search);
      initialSearch = params.get('q') || '';
    }
  } catch (e) {}

  const state = {
    currentCurrency: savedCurrency,
    profile: profile,
    currentFilter: 'all',
    categoryFilter: 'all',
    dateRange: 'month',
    searchQuery: initialSearch,
    transactions: transactions,
    revealPII: false,
    chartMode: 'categories'
  };

  let dashboardChartInstance = null;

  // DOM Elements - Header & Search
  const currencySelect = document.getElementById('currencySelect');
  const dateRangeSelect = document.getElementById('dateRangeSelect');
  const dateRangeBtns = document.querySelectorAll('.date-range-btn');
  const searchInput = document.getElementById('searchInput');
  const userAvatar = document.getElementById('userAvatar');
  const displayStudentName = document.getElementById('displayStudentName');
  const userProfileHeaderBtn = document.getElementById('userProfileHeaderBtn');

  // DOM Elements - Mobile Navigation Sidebar
  const menuToggle = document.getElementById('menuToggle');
  const appSidebar = document.getElementById('appSidebar');
  const sidebarBackdrop = document.getElementById('sidebarBackdrop');

  // DOM Elements - Action Buttons
  const openTransactionModalBtn = document.getElementById('openTransactionModalBtn');
  const openProfileModalBtn = document.getElementById('openProfileModalBtn');
  const settingsBtn = document.getElementById('settingsBtn');

  // DOM Elements - KPI Cards
  const kpiBalance = document.getElementById('kpiBalance');
  const kpiEnteredAmount = document.getElementById('kpiEnteredAmount');
  const kpiTotalSpent = document.getElementById('kpiTotalSpent');
  const kpiBalanceGrowth = document.getElementById('kpiBalanceGrowth');
  const toggleEnteredEditBtn = document.getElementById('toggleEnteredEditBtn');
  const inlineEnteredForm = document.getElementById('inlineEnteredForm');
  const inlineEnteredInput = document.getElementById('inlineEnteredInput');
  const cancelInlineEnteredBtn = document.getElementById('cancelInlineEnteredBtn');

  const kpiExpenses = document.getElementById('kpiExpenses');
  const kpiExpensesSub = document.getElementById('kpiExpensesSub');
  const kpiExpensesPctBadge = document.getElementById('kpiExpensesPctBadge');

  const kpiTransportExpenses = document.getElementById('kpiTransportExpenses');
  const kpiTransportSub = document.getElementById('kpiTransportSub');
  const kpiSnacksThingsExpenses = document.getElementById('kpiSnacksThingsExpenses');
  const kpiSnacksThingsSub = document.getElementById('kpiSnacksThingsSub');

  const kpiIncome = document.getElementById('kpiIncome');
  const kpiIncomeSub = document.getElementById('kpiIncomeSub');
  const kpiTuition = document.getElementById('kpiTuition');
  const kpiSavings = document.getElementById('kpiSavings');
  const kpiSavingsPct = document.getElementById('kpiSavingsPct');
  const savingsProgressBar = document.getElementById('savingsProgressBar');

  // DOM Elements - Quick Spend Form & Presets
  const quickSpendForm = document.getElementById('quickSpendForm');
  const quickDesc = document.getElementById('quickDesc');
  const quickAmount = document.getElementById('quickAmount');
  const quickAmountLabel = document.getElementById('quickAmountLabel');
  const quickCategory = document.getElementById('quickCategory');
  const presetChips = document.querySelectorAll('.preset-chip');

  // DOM Elements - Dashboard Snapshot & Budget Tracker
  const dashboardRecentList = document.getElementById('dashboardRecentList');
  const budgetProgressBar = document.getElementById('budgetProgressBar');
  const budgetPercentLabel = document.getElementById('budgetPercentLabel');
  const budgetSubtitle = document.getElementById('budgetSubtitle');

  // Category Breakdown Bars
  const catTransportAmount = document.getElementById('catTransportAmount');
  const catSnacksThingsAmount = document.getElementById('catSnacksThingsAmount');
  const catFoodAmount = document.getElementById('catFoodAmount');
  const catAcademicAmount = document.getElementById('catAcademicAmount');
  const catHousingAmount = document.getElementById('catHousingAmount');
  const catPersonalAmount = document.getElementById('catPersonalAmount');

  const catTransportBar = document.getElementById('catTransportBar');
  const catSnacksThingsBar = document.getElementById('catSnacksThingsBar');
  const catFoodBar = document.getElementById('catFoodBar');
  const catAcademicBar = document.getElementById('catAcademicBar');
  const catHousingBar = document.getElementById('catHousingBar');
  const catPersonalBar = document.getElementById('catPersonalBar');
  const studentTipText = document.getElementById('studentTipText');

  // Dashboard Chart Elements
  const dashboardChartCanvas = document.getElementById('dashboardChartCanvas');
  const chartModePills = document.querySelectorAll('.pill[data-chart-mode]');

  // Transactions Page Elements
  const filterPills = document.querySelectorAll('.pill[data-filter]');
  const categoryFilterSelect = document.getElementById('categoryFilterSelect');
  const transactionList = document.getElementById('transactionList');
  const txSummaryCount = document.getElementById('txSummaryCount');
  const txSummarySpent = document.getElementById('txSummarySpent');
  const txSummaryIncome = document.getElementById('txSummaryIncome');

  // Budgets Page Form Elements
  const budgetPageForm = document.getElementById('budgetPageForm');
  const bpStudentName = document.getElementById('bpStudentName');
  const bpEnteredBalance = document.getElementById('bpEnteredBalance');
  const bpMonthlyBudget = document.getElementById('bpMonthlyBudget');
  const bpTuition = document.getElementById('bpTuition');
  const bpSavingsGoal = document.getElementById('bpSavingsGoal');
  const bpSavingsCurrent = document.getElementById('bpSavingsCurrent');
  const bpBudgetLimitDisplay = document.getElementById('bpBudgetLimitDisplay');

  // Reports Page Elements
  const reportsCategoryTableBody = document.getElementById('reportsCategoryTableBody');
  const exportCsvBtn = document.getElementById('exportCsvBtn');

  // Settings Page Elements
  const settingsStudentId = document.getElementById('settingsStudentId');
  const settingsUserEmailDisplay = document.getElementById('settingsUserEmailDisplay');
  const settingsAuthProvider = document.getElementById('settingsAuthProvider');
  const togglePrivacyBtn = document.getElementById('togglePrivacyBtn');
  const settingsProfileForm = document.getElementById('settingsProfileForm');
  const spStudentName = document.getElementById('spStudentName');
  const spUniversity = document.getElementById('spUniversity');
  const changePasswordCard = document.getElementById('changePasswordCard');
  const changePasswordForm = document.getElementById('changePasswordForm');
  const cpCurrentPass = document.getElementById('cpCurrentPass');
  const cpNewPass = document.getElementById('cpNewPass');
  const cpConfirmPass = document.getElementById('cpConfirmPass');
  const deleteAccountBtn = document.getElementById('deleteAccountBtn');

  // Modal 1: Add/Edit Transaction
  const transactionModal = document.getElementById('transactionModal');
  const transactionForm = document.getElementById('transactionForm');
  const txModalTitle = document.getElementById('txModalTitle');
  const txSubmitBtn = document.getElementById('txSubmitBtn');
  const txEditId = document.getElementById('txEditId');
  const txDesc = document.getElementById('txDesc');
  const txAmount = document.getElementById('txAmount');
  const txAmountLabel = document.getElementById('txAmountLabel');
  const txType = document.getElementById('txType');
  const txCategory = document.getElementById('txCategory');
  const closeTransactionModalBtn = document.getElementById('closeTransactionModalBtn');
  const cancelTransactionModalBtn = document.getElementById('cancelTransactionModalBtn');

  // Modal 2: Edit Profile / Entered Amount & Limits
  const profileModal = document.getElementById('profileModal');
  const profileForm = document.getElementById('profileForm');
  const closeProfileModalBtn = document.getElementById('closeProfileModalBtn');
  const cancelProfileModalBtn = document.getElementById('cancelProfileModalBtn');
  const inputStudentName = document.getElementById('inputStudentName');
  const inputExactBalance = document.getElementById('inputExactBalance');
  const inputMonthlyBudget = document.getElementById('inputMonthlyBudget');
  const inputTuition = document.getElementById('inputTuition');
  const inputSavingsGoal = document.getElementById('inputSavingsGoal');
  const inputSavingsCurrent = document.getElementById('inputSavingsCurrent');
  const lblExactBalance = document.getElementById('lblExactBalance');
  const lblMonthlyBudget = document.getElementById('lblMonthlyBudget');
  const lblTuition = document.getElementById('lblTuition');
  const lblSavingsGoal = document.getElementById('lblSavingsGoal');
  const lblSavingsCurrent = document.getElementById('lblSavingsCurrent');

  const resetDataBtn = document.getElementById('resetDataBtn');

  // Format money helper based on active currency
  function formatMoney(amountInUSD) {
    const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
    const converted = (amountInUSD || 0) * curr.rate;
    const absVal = Math.abs(converted);
    const formatted = absVal.toLocaleString('en-US', {
      minimumFractionDigits: curr.decimals,
      maximumFractionDigits: curr.decimals
    });
    return converted < 0 ? `-${curr.symbol}${formatted}` : `${curr.symbol}${formatted}`;
  }

  async function saveProfile() {
    await Auth.saveEncryptedItem(PROFILE_KEY, state.profile, currentUser);
  }

  async function saveTransactions() {
    await Auth.saveEncryptedItem(TRANSACTIONS_KEY, state.transactions, currentUser);
  }

  async function setCurrency(newCurrency) {
    if (!CURRENCIES[newCurrency]) return;
    state.currentCurrency = newCurrency;
    await Auth.saveEncryptedItem(CURRENCY_KEY, newCurrency, currentUser);

    if (currencySelect) currencySelect.value = newCurrency;

    const curr = CURRENCIES[newCurrency];
    const sym = curr.symbol.trim();
    if (txAmountLabel) txAmountLabel.textContent = `Total Amount (${sym})`;
    if (quickAmountLabel) quickAmountLabel.textContent = `Amount (${sym})`;
    if (lblExactBalance) lblExactBalance.textContent = `Entered Amount (${sym})`;
    if (lblMonthlyBudget) lblMonthlyBudget.textContent = `Monthly Budget (${sym})`;
    if (lblTuition) lblTuition.textContent = `Tuition & Aid (${sym})`;
    if (lblSavingsGoal) lblSavingsGoal.textContent = `Savings Goal Target (${sym})`;
    if (lblSavingsCurrent) lblSavingsCurrent.textContent = `Current Savings Saved (${sym})`;

    updateStats();
    renderTransactions();
  }

  if (currencySelect) {
    currencySelect.value = state.currentCurrency;
    currencySelect.addEventListener('change', (e) => {
      setCurrency(e.target.value);
      showToast(`Currency changed to ${state.currentCurrency}`);
    });
  }

  if (dateRangeSelect) {
    dateRangeSelect.addEventListener('change', (e) => {
      state.dateRange = e.target.value;
      updateStats();
      renderTransactions();
      showToast(`Showing data for: ${dateRangeSelect.options[dateRangeSelect.selectedIndex].text}`);
    });
  }

  if (dateRangeBtns && dateRangeBtns.length > 0) {
    dateRangeBtns.forEach(btn => {
      btn.addEventListener('click', () => {
        dateRangeBtns.forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        state.dateRange = btn.getAttribute('data-range') || 'month';
        updateStats();
        renderTransactions();
        showToast(`Showing data for: ${btn.textContent.trim()}`);
      });
    });
  }

  // Mobile Sidebar Drawer Controls
  function closeSidebarMobile() {
    if (appSidebar) appSidebar.classList.remove('open');
    if (sidebarBackdrop) sidebarBackdrop.classList.remove('active');
  }

  function openSidebarMobile() {
    if (appSidebar) appSidebar.classList.add('open');
    if (sidebarBackdrop) sidebarBackdrop.classList.add('active');
  }

  if (menuToggle) {
    menuToggle.addEventListener('click', () => {
      if (appSidebar && appSidebar.classList.contains('open')) {
        closeSidebarMobile();
      } else {
        openSidebarMobile();
      }
    });
  }

  if (sidebarBackdrop) {
    sidebarBackdrop.addEventListener('click', closeSidebarMobile);
  }

  if (settingsBtn) {
    settingsBtn.addEventListener('click', () => {
      window.location.href = 'settings.html';
    });
  }

  if (userProfileHeaderBtn) {
    userProfileHeaderBtn.addEventListener('click', () => {
      window.location.href = 'settings.html';
    });
  }

  // Inline Entered Amount Editor inside Total Balance Card
  if (toggleEnteredEditBtn && inlineEnteredForm && inlineEnteredInput) {
    toggleEnteredEditBtn.addEventListener('click', () => {
      const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
      const currentEntered = (state.profile.enteredBalanceUSD || 0) * curr.rate;
      inlineEnteredInput.value = currentEntered.toFixed(curr.decimals);
      inlineEnteredForm.style.display = 'flex';
      inlineEnteredInput.focus();
      inlineEnteredInput.select();
    });
  }

  if (cancelInlineEnteredBtn && inlineEnteredForm) {
    cancelInlineEnteredBtn.addEventListener('click', () => {
      inlineEnteredForm.style.display = 'none';
    });
  }

  if (inlineEnteredForm && inlineEnteredInput) {
    inlineEnteredForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const val = parseFloat(inlineEnteredInput.value);
      if (isNaN(val) || val < 0) {
        alert('Please enter a valid non-negative amount.');
        return;
      }
      const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
      state.profile.enteredBalanceUSD = val / curr.rate;
      inlineEnteredForm.style.display = 'none';
      updateStats();
      await saveProfile();
      showToast(`Entered amount set to ${formatMoney(state.profile.enteredBalanceUSD)}`);
    });
  }

  // Quick Spend Form & 1-Click Preset Chips
  async function addSpendTransaction(desc, amountInActiveCurrency, category) {
    const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
    const amountUSD = amountInActiveCurrency / curr.rate;
    const dateStr = new Date().toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });

    const newTx = {
      id: Date.now() + Math.floor(Math.random() * 1000),
      desc: desc,
      category: category,
      type: 'expense',
      amountUSD: amountUSD,
      date: dateStr,
      timestamp: Date.now()
    };

    state.transactions.unshift(newTx);
    updateStats();
    renderTransactions();
    await saveTransactions();
    await saveProfile();
    showToast(`Spent ${formatMoney(amountUSD)} on ${desc} (${category})`);
  }

  if (quickSpendForm) {
    quickSpendForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const desc = quickDesc.value.trim();
      const amt = parseFloat(quickAmount.value);
      const cat = quickCategory.value;

      if (!desc || isNaN(amt) || amt <= 0) {
        alert('Please enter a valid item description and spend amount.');
        return;
      }

      await addSpendTransaction(desc, amt, cat);
      quickSpendForm.reset();
    });
  }

  presetChips.forEach(chip => {
    chip.addEventListener('click', async () => {
      const desc = chip.getAttribute('data-desc');
      const amtInINR = parseFloat(chip.getAttribute('data-amount'));
      const cat = chip.getAttribute('data-cat');

      const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
      const amountInActiveCurr = (amtInINR / INR_RATE) * curr.rate;
      await addSpendTransaction(desc, amountInActiveCurr, cat);
    });
  });

  function isSnacksOrThingsCategory(category) {
    return category === 'Snacks & Things' || category === 'Snacks' || category === 'Things';
  }

  function refreshSettingsIdentityDisplay() {
    if (settingsStudentId) {
      settingsStudentId.textContent = state.revealPII ? `#${currentUser.studentId}` : `#${maskedStuId}`;
    }
    if (settingsUserEmailDisplay) {
      settingsUserEmailDisplay.textContent = state.revealPII ? currentUser.email : maskedEmail;
    }
    if (settingsAuthProvider) {
      settingsAuthProvider.textContent = currentUser.authProvider === 'google' ? 'Google Sign-In (Verified)' : 'Email & Password';
    }
    if (togglePrivacyBtn) {
      togglePrivacyBtn.textContent = state.revealPII ? 'Hide Details' : 'Show Details';
    }
    if (changePasswordCard) {
      changePasswordCard.style.display = currentUser.authProvider === 'password' ? 'block' : 'none';
    }
  }

  if (togglePrivacyBtn) {
    togglePrivacyBtn.addEventListener('click', () => {
      state.revealPII = !state.revealPII;
      refreshSettingsIdentityDisplay();
    });
  }

  function getTxLocalDate(tx) {
    if (tx && typeof tx.timestamp === 'number' && !isNaN(tx.timestamp)) {
      return new Date(tx.timestamp);
    }
    if (tx && tx.date) {
      const parsed = new Date(tx.date);
      if (!isNaN(parsed.getTime())) return parsed;
    }
    return new Date();
  }

  function isSameLocalDay(d1, d2) {
    return d1.getFullYear() === d2.getFullYear() &&
      d1.getMonth() === d2.getMonth() &&
      d1.getDate() === d2.getDate();
  }

  function getFilteredByDateRange(txList) {
    if (!state.dateRange || state.dateRange === 'all') return txList;
    const now = new Date();
    const todayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const yesterdayStart = new Date(todayStart);
    yesterdayStart.setDate(yesterdayStart.getDate() - 1);

    const weekStart = new Date(todayStart);
    weekStart.setDate(weekStart.getDate() - todayStart.getDay()); // Sunday of current week

    return txList.filter(tx => {
      const txDate = getTxLocalDate(tx);
      const txDayStart = new Date(txDate.getFullYear(), txDate.getMonth(), txDate.getDate());

      if (state.dateRange === 'today') {
        return isSameLocalDay(txDayStart, todayStart);
      }
      if (state.dateRange === 'yesterday') {
        return isSameLocalDay(txDayStart, yesterdayStart);
      }
      if (state.dateRange === 'week') {
        return txDayStart >= weekStart && txDayStart <= todayStart;
      }
      if (state.dateRange === 'month') {
        return txDate.getFullYear() === now.getFullYear() && txDate.getMonth() === now.getMonth();
      }
      return true;
    });
  }

  // Calculate & Update Stats across all pages
  function updateStats() {
    // Overall wallet balance uses all transactions
    const allExpensesUSD = state.transactions
      .filter(tx => tx.type === 'expense')
      .reduce((sum, tx) => sum + tx.amountUSD, 0);
    const allIncomeUSD = state.transactions
      .filter(tx => tx.type === 'income')
      .reduce((sum, tx) => sum + tx.amountUSD, 0);

    const enteredUSD = state.profile.enteredBalanceUSD || 0;
    const remainingBalanceUSD = enteredUSD + allIncomeUSD - allExpensesUSD;
    state.profile.currentBalanceUSD = remainingBalanceUSD;

    // Period-filtered transactions for KPIs, Chart, Breakdown & Ledger
    const rangeTx = getFilteredByDateRange(state.transactions);
    const expenseTx = rangeTx.filter(tx => tx.type === 'expense');
    const incomeTx = rangeTx.filter(tx => tx.type === 'income');

    const totalExpensesUSD = expenseTx.reduce((sum, tx) => sum + tx.amountUSD, 0);
    const totalIncomeUSD = incomeTx.reduce((sum, tx) => sum + tx.amountUSD, 0);

    if (displayStudentName) displayStudentName.textContent = state.profile.studentName;
    if (sidebarStudentName) sidebarStudentName.textContent = state.profile.studentName;

    const heroStudentName = document.getElementById('heroStudentName');
    const heroSubtitle = document.getElementById('heroSubtitle');
    if (heroStudentName) heroStudentName.textContent = state.profile.studentName;
    if (heroSubtitle) {
      const uni = state.profile.university ? `${state.profile.university} • ` : '';
      heroSubtitle.textContent = `${uni}Private Encrypted Financial Workspace`;
    }

    const parts = state.profile.studentName.trim().split(' ');
    const initials = parts.length > 1 ? (parts[0][0] + parts[1][0]) : parts[0].slice(0, 2);
    if (userAvatar) userAvatar.textContent = initials.toUpperCase();
    if (sidebarAvatar) sidebarAvatar.textContent = initials.toUpperCase();

    if (kpiBalance) kpiBalance.textContent = formatMoney(remainingBalanceUSD);
    if (kpiEnteredAmount) kpiEnteredAmount.textContent = formatMoney(enteredUSD);
    if (kpiTotalSpent) kpiTotalSpent.textContent = `-${formatMoney(allExpensesUSD)}`;
    if (kpiBalanceGrowth) {
      if (allIncomeUSD > 0) {
        kpiBalanceGrowth.textContent = `Entered ${formatMoney(enteredUSD)} + Added ${formatMoney(allIncomeUSD)} − Spent ${formatMoney(allExpensesUSD)}`;
      } else {
        kpiBalanceGrowth.textContent = `Entered ${formatMoney(enteredUSD)} − Spent ${formatMoney(allExpensesUSD)}`;
      }
    }

    if (kpiExpenses) kpiExpenses.textContent = formatMoney(totalExpensesUSD);
    if (kpiExpensesSub) {
      kpiExpensesSub.textContent = `Budget: ${formatMoney(state.profile.monthlyBudgetUSD)}`;
    }
    const rawPct = Math.round((totalExpensesUSD / (state.profile.monthlyBudgetUSD || 1)) * 100);
    const budgetPct = Math.min(100, rawPct);
    if (kpiExpensesPctBadge) {
      kpiExpensesPctBadge.textContent = `${rawPct}% used`;
    }

    const transportTx = expenseTx.filter(t => t.category === 'Transport');
    const snacksThingsTx = expenseTx.filter(t => isSnacksOrThingsCategory(t.category));
    const foodTx = expenseTx.filter(t => t.category === 'Food');
    const academicTx = expenseTx.filter(t => t.category === 'Academic');
    const housingTx = expenseTx.filter(t => t.category === 'Housing');
    const personalTx = expenseTx.filter(t => t.category === 'Personal');

    const transportUSD = transportTx.reduce((s, t) => s + t.amountUSD, 0);
    const snacksThingsUSD = snacksThingsTx.reduce((s, t) => s + t.amountUSD, 0);
    const foodUSD = foodTx.reduce((s, t) => s + t.amountUSD, 0);
    const academicUSD = academicTx.reduce((s, t) => s + t.amountUSD, 0);
    const housingUSD = housingTx.reduce((s, t) => s + t.amountUSD, 0);
    const personalUSD = personalTx.reduce((s, t) => s + t.amountUSD, 0);

    if (kpiTransportExpenses) kpiTransportExpenses.textContent = formatMoney(transportUSD);
    if (kpiTransportSub) {
      kpiTransportSub.textContent = transportTx.length > 0
        ? `${transportTx.length} transport ${transportTx.length === 1 ? 'entry' : 'entries'} (Bus, Travel)`
        : 'No transport spends yet';
    }

    if (kpiSnacksThingsExpenses) kpiSnacksThingsExpenses.textContent = formatMoney(snacksThingsUSD);
    if (kpiSnacksThingsSub) {
      kpiSnacksThingsSub.textContent = snacksThingsTx.length > 0
        ? `${snacksThingsTx.length} ${snacksThingsTx.length === 1 ? 'item' : 'items'} (Tea, Snacks, Things)`
        : 'No snacks or things yet';
    }

    if (kpiIncome) kpiIncome.textContent = formatMoney(totalIncomeUSD);
    if (kpiIncomeSub) {
      kpiIncomeSub.textContent = totalIncomeUSD > 0 ? 'Added Top-ups / Aid' : 'No extra top-ups';
    }
    if (kpiTuition) kpiTuition.textContent = formatMoney(state.profile.tuitionUSD);
    if (kpiSavings) {
      kpiSavings.textContent = `${formatMoney(state.profile.savingsCurrentUSD)} / ${formatMoney(state.profile.savingsGoalUSD)}`;
    }
    const savingsPct = state.profile.savingsGoalUSD > 0
      ? Math.round((state.profile.savingsCurrentUSD / state.profile.savingsGoalUSD) * 100)
      : 0;
    if (kpiSavingsPct) {
      kpiSavingsPct.textContent = `${savingsPct}% accomplished`;
    }
    if (savingsProgressBar) {
      savingsProgressBar.style.width = `${Math.min(100, savingsPct)}%`;
    }

    if (budgetPercentLabel) budgetPercentLabel.textContent = `${budgetPct}%`;
    if (budgetProgressBar) {
      budgetProgressBar.style.width = `${budgetPct}%`;
      if (budgetPct >= 90) {
        budgetProgressBar.style.background = 'linear-gradient(90deg, #EF4444, #DC2626)';
      } else if (budgetPct >= 75) {
        budgetProgressBar.style.background = 'linear-gradient(90deg, #F59E0B, #D97706)';
      } else {
        budgetProgressBar.style.background = 'linear-gradient(90deg, #3B82F6, #2563EB)';
      }
    }
    if (budgetSubtitle) {
      const remainingBudgetUSD = Math.max(0, state.profile.monthlyBudgetUSD - totalExpensesUSD);
      budgetSubtitle.textContent = `${formatMoney(remainingBudgetUSD)} remaining of ${formatMoney(state.profile.monthlyBudgetUSD)} budget`;
    }

    if (txSummaryCount) txSummaryCount.textContent = String(rangeTx.length);
    if (txSummarySpent) txSummarySpent.textContent = formatMoney(totalExpensesUSD);
    if (txSummaryIncome) txSummaryIncome.textContent = formatMoney(totalIncomeUSD);

    const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
    if (bpBudgetLimitDisplay) bpBudgetLimitDisplay.textContent = formatMoney(state.profile.monthlyBudgetUSD);
    if (bpStudentName) bpStudentName.value = state.profile.studentName;
    if (bpEnteredBalance) bpEnteredBalance.value = (enteredUSD * curr.rate).toFixed(curr.decimals);
    if (bpMonthlyBudget) bpMonthlyBudget.value = (state.profile.monthlyBudgetUSD * curr.rate).toFixed(curr.decimals);
    if (bpTuition) bpTuition.value = (state.profile.tuitionUSD * curr.rate).toFixed(curr.decimals);
    if (bpSavingsGoal) bpSavingsGoal.value = (state.profile.savingsGoalUSD * curr.rate).toFixed(curr.decimals);
    if (bpSavingsCurrent) bpSavingsCurrent.value = (state.profile.savingsCurrentUSD * curr.rate).toFixed(curr.decimals);

    const baseExpenses = totalExpensesUSD > 0 ? totalExpensesUSD : 1;
    const trPct = totalExpensesUSD > 0 ? Math.round((transportUSD / baseExpenses) * 100) : 0;
    const snPct = totalExpensesUSD > 0 ? Math.round((snacksThingsUSD / baseExpenses) * 100) : 0;
    const fPct = totalExpensesUSD > 0 ? Math.round((foodUSD / baseExpenses) * 100) : 0;
    const aPct = totalExpensesUSD > 0 ? Math.round((academicUSD / baseExpenses) * 100) : 0;
    const hPct = totalExpensesUSD > 0 ? Math.round((housingUSD / baseExpenses) * 100) : 0;
    const pPct = totalExpensesUSD > 0 ? Math.round((personalUSD / baseExpenses) * 100) : 0;

    if (catTransportAmount) catTransportAmount.textContent = `${formatMoney(transportUSD)} (${trPct}%)`;
    if (catSnacksThingsAmount) catSnacksThingsAmount.textContent = `${formatMoney(snacksThingsUSD)} (${snPct}%)`;
    if (catFoodAmount) catFoodAmount.textContent = `${formatMoney(foodUSD)} (${fPct}%)`;
    if (catAcademicAmount) catAcademicAmount.textContent = `${formatMoney(academicUSD)} (${aPct}%)`;
    if (catHousingAmount) catHousingAmount.textContent = `${formatMoney(housingUSD)} (${hPct}%)`;
    if (catPersonalAmount) catPersonalAmount.textContent = `${formatMoney(personalUSD)} (${pPct}%)`;

    if (catTransportBar) catTransportBar.style.width = `${trPct}%`;
    if (catSnacksThingsBar) catSnacksThingsBar.style.width = `${snPct}%`;
    if (catFoodBar) catFoodBar.style.width = `${fPct}%`;
    if (catAcademicBar) catAcademicBar.style.width = `${aPct}%`;
    if (catHousingBar) catHousingBar.style.width = `${hPct}%`;
    if (catPersonalBar) catPersonalBar.style.width = `${pPct}%`;

    if (reportsCategoryTableBody) {
      const catRows = [
        { label: 'Transport (Bus, Travel)', count: transportTx.length, amountUSD: transportUSD, pct: trPct, badge: 'badge-cat-transport' },
        { label: 'Snacks & Things (Tea, Items)', count: snacksThingsTx.length, amountUSD: snacksThingsUSD, pct: snPct, badge: 'badge-cat-snacks' },
        { label: 'Food & Meals', count: foodTx.length, amountUSD: foodUSD, pct: fPct, badge: 'badge-category' },
        { label: 'Academic & Supplies', count: academicTx.length, amountUSD: academicUSD, pct: aPct, badge: 'badge-category' },
        { label: 'Housing & Utilities', count: housingTx.length, amountUSD: housingUSD, pct: hPct, badge: 'badge-category' },
        { label: 'Personal & Leisure', count: personalTx.length, amountUSD: personalUSD, pct: pPct, badge: 'badge-category' }
      ];
      reportsCategoryTableBody.innerHTML = catRows.map(r => `
        <tr>
          <td><span class="badge ${r.badge}">${escapeHtml(r.label)}</span></td>
          <td class="tabular-nums">${r.count}</td>
          <td class="text-right amount-expense tabular-nums">${formatMoney(r.amountUSD)}</td>
          <td class="text-right tabular-nums" style="font-weight:700;">${r.pct}%</td>
        </tr>
      `).join('');
    }

    refreshSettingsIdentityDisplay();
    if (spStudentName) spStudentName.value = state.profile.studentName;
    if (spUniversity) spUniversity.value = state.profile.university || '';

    if (studentTipText) {
      if (remainingBalanceUSD < 0) {
        studentTipText.textContent = `Warning: Total spent (${formatMoney(totalExpensesUSD)}) exceeds your entered amount (${formatMoney(enteredUSD)}).`;
      } else if (snacksThingsUSD > transportUSD) {
        studentTipText.textContent = `Snacks & Things (${formatMoney(snacksThingsUSD)}) is currently your top spend category ahead of Transport (${formatMoney(transportUSD)}).`;
      } else {
        studentTipText.textContent = `You entered ${formatMoney(enteredUSD)}, spent ${formatMoney(totalExpensesUSD)}, and have ${formatMoney(remainingBalanceUSD)} remaining.`;
      }
    }

    renderDashboardRecent();
    renderDashboardChart({
      enteredUSD,
      totalExpensesUSD,
      remainingBalanceUSD,
      transportUSD,
      snacksThingsUSD,
      foodUSD,
      academicUSD,
      housingUSD,
      personalUSD
    });

    if (window.lucide && typeof window.lucide.createIcons === 'function') {
      window.lucide.createIcons();
    }
  }

  function renderDashboardChart(metrics) {
    if (!dashboardChartCanvas || typeof window.Chart === 'undefined') return;
    const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
    const toVal = (usd) => Number(((usd || 0) * curr.rate).toFixed(curr.decimals));

    const isBalanceMode = state.chartMode === 'balance';
    const labels = isBalanceMode
      ? ['Entered Amount', 'Total Spent', 'Remaining Balance']
      : ['Transport', 'Snacks & Things', 'Food', 'Academic', 'Housing', 'Personal'];

    const values = isBalanceMode
      ? [toVal(metrics.enteredUSD), toVal(metrics.totalExpensesUSD), toVal(Math.max(0, metrics.remainingBalanceUSD))]
      : [
          toVal(metrics.transportUSD),
          toVal(metrics.snacksThingsUSD),
          toVal(metrics.foodUSD),
          toVal(metrics.academicUSD),
          toVal(metrics.housingUSD),
          toVal(metrics.personalUSD)
        ];

    const colors = isBalanceMode
      ? ['#2563EB', '#EF4444', '#10B981']
      : ['#8B5CF6', '#F59E0B', '#10B981', '#2563EB', '#EC4899', '#64748B'];

    if (!dashboardChartInstance) {
      const ctx = dashboardChartCanvas.getContext('2d');
      dashboardChartInstance = new window.Chart(ctx, {
        type: 'bar',
        data: {
          labels,
          datasets: [{
            label: isBalanceMode ? 'Amount' : 'Spent',
            data: values,
            backgroundColor: colors,
            borderRadius: 8,
            maxBarThickness: 54
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { display: false },
            tooltip: {
              backgroundColor: '#0F172A',
              titleFont: { family: 'Inter', size: 12, weight: '700' },
              bodyFont: { family: 'Inter', size: 12 },
              padding: 10,
              cornerRadius: 8,
              callbacks: {
                label: (ctxItem) => {
                  const activeCurr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
                  return ` ${activeCurr.symbol}${Number(ctxItem.parsed.y || 0).toLocaleString('en-US', {
                    minimumFractionDigits: activeCurr.decimals,
                    maximumFractionDigits: activeCurr.decimals
                  })}`;
                }
              }
            }
          },
          scales: {
            x: {
              grid: { display: false },
              ticks: { color: '#475569', font: { family: 'Inter', size: 11, weight: '600' } }
            },
            y: {
              beginAtZero: true,
              grid: { color: '#F1F5F9' },
              ticks: {
                color: '#94A3B8',
                font: { family: 'Inter', size: 11 },
                callback: (val) => {
                  const activeCurr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
                  return `${activeCurr.symbol}${val}`;
                }
              }
            }
          }
        }
      });
    } else {
      dashboardChartInstance.data.labels = labels;
      dashboardChartInstance.data.datasets[0].label = isBalanceMode ? 'Amount' : 'Spent';
      dashboardChartInstance.data.datasets[0].data = values;
      dashboardChartInstance.data.datasets[0].backgroundColor = colors;
      dashboardChartInstance.update();
    }
  }

  function renderDashboardRecent() {
    if (!dashboardRecentList) return;
    const recent = state.transactions.slice(0, 4);
    if (recent.length === 0) {
      dashboardRecentList.innerHTML = `
        <div class="recent-tx-item" style="justify-content:center;color:var(--text-muted);font-size:0.85rem;">
          No transactions recorded yet. Click "+ FundFlow" to begin.
        </div>
      `;
      return;
    }
    dashboardRecentList.innerHTML = recent.map(tx => {
      const isExpense = tx.type === 'expense';
      const prefix = isExpense ? '-' : '+';
      const amtClass = isExpense ? 'amount-expense' : 'amount-income';
      return `
        <div class="recent-tx-item">
          <div class="recent-tx-left">
            <span class="recent-tx-title">${escapeHtml(tx.desc)}</span>
            <span class="recent-tx-meta">${escapeHtml(tx.category)} • ${escapeHtml(tx.date)}</span>
          </div>
          <span class="recent-tx-amount ${amtClass}">${prefix}${formatMoney(tx.amountUSD)}</span>
        </div>
      `;
    }).join('');
  }

  async function deleteTransactionById(id) {
    const tx = state.transactions.find(t => t.id === id);
    if (!tx) return;

    if (confirm(`Delete transaction "${tx.desc}"?`)) {
      state.transactions = state.transactions.filter(t => t.id !== id);
      updateStats();
      renderTransactions();
      await saveTransactions();
      await saveProfile();
      showToast(`Deleted "${tx.desc}"`);
    }
  }

  function editTransactionById(id) {
    const tx = state.transactions.find(t => t.id === id);
    if (!tx || !transactionModal) return;

    const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
    const convertedAmount = (tx.amountUSD * curr.rate).toFixed(curr.decimals);

    txEditId.value = tx.id;
    txDesc.value = tx.desc;
    txAmount.value = convertedAmount;
    txType.value = tx.type;
    txCategory.value = tx.category;

    txModalTitle.textContent = `Edit Transaction: ${tx.desc}`;
    txSubmitBtn.textContent = 'Save Changes';

    transactionModal.classList.add('open');
  }

  // Event delegation on transactionList (zero inline onclick attributes)
  if (transactionList) {
    transactionList.addEventListener('click', (e) => {
      const btn = e.target.closest ? e.target.closest('button[data-action]') : null;
      if (!btn) return;
      const action = btn.getAttribute('data-action');
      const id = parseInt(btn.getAttribute('data-id'), 10);
      if (isNaN(id)) return;
      if (action === 'edit') editTransactionById(id);
      else if (action === 'delete') deleteTransactionById(id);
    });
  }

  function renderTransactions() {
    if (!transactionList) return;

    let filtered = getFilteredByDateRange(state.transactions);

    if (state.currentFilter !== 'all') {
      filtered = filtered.filter(tx => tx.type === state.currentFilter);
    }

    if (state.categoryFilter && state.categoryFilter !== 'all') {
      if (state.categoryFilter === 'Snacks & Things') {
        filtered = filtered.filter(tx => isSnacksOrThingsCategory(tx.category));
      } else {
        filtered = filtered.filter(tx => tx.category === state.categoryFilter);
      }
    }

    if (state.searchQuery.trim() !== '') {
      const q = state.searchQuery.toLowerCase();
      filtered = filtered.filter(tx =>
        tx.desc.toLowerCase().includes(q) ||
        tx.category.toLowerCase().includes(q) ||
        tx.type.toLowerCase().includes(q)
      );
    }

    if (filtered.length === 0) {
      transactionList.innerHTML = `
        <tr>
          <td colspan="6" style="text-align: center; padding: 3rem 1rem; color: var(--text-muted);">
            <div style="font-size: 1.6rem; margin-bottom: 0.5rem;">📝</div>
            <div style="font-weight: 700; color: var(--text-main); margin-bottom: 0.25rem;">No matching transactions</div>
            <div style="font-size: 0.85rem;">Click the <strong>"+ FundFlow"</strong> button or adjust your filters.</div>
          </td>
        </tr>
      `;
      return;
    }

    transactionList.innerHTML = filtered.map(tx => {
      const isExpense = tx.type === 'expense';
      const typeBadge = isExpense
        ? '<span class="badge badge-expense">Spend</span>'
        : '<span class="badge badge-income">Income</span>';
      const amountPrefix = isExpense ? '-' : '+';
      const amountClass = isExpense ? 'amount-expense' : 'amount-income';

      let catClass = 'badge-category';
      if (tx.category === 'Transport') catClass = 'badge-category badge-cat-transport';
      else if (isSnacksOrThingsCategory(tx.category)) catClass = 'badge-category badge-cat-snacks';

      return `
        <tr>
          <td>
            <div style="font-weight: 600; color: var(--text-main);">${escapeHtml(tx.desc)}</div>
            <div style="font-size: 0.72rem; color: var(--text-light); margin-top: 2px;">${typeBadge}</div>
          </td>
          <td>
            <span class="badge ${catClass}">${escapeHtml(tx.category)}</span>
          </td>
          <td style="color: var(--text-muted); font-size: 0.82rem;">${escapeHtml(tx.date)}</td>
          <td>
            <span class="badge-status status-completed">
              <span class="status-dot"></span>
              <span>Completed</span>
            </span>
          </td>
          <td class="text-right ${amountClass}" style="font-size: 0.95rem;">
            ${amountPrefix}${formatMoney(tx.amountUSD)}
          </td>
          <td style="text-align: center;">
            <div class="action-buttons-wrap">
              <button type="button" class="action-btn edit-btn" data-action="edit" data-id="${tx.id}" title="Edit Transaction">✎</button>
              <button type="button" class="action-btn delete-btn" data-action="delete" data-id="${tx.id}" title="Delete Transaction">✕</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');

    if (window.lucide && typeof window.lucide.createIcons === 'function') {
      window.lucide.createIcons();
    }
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  chartModePills.forEach(pill => {
    pill.addEventListener('click', () => {
      chartModePills.forEach(p => p.classList.remove('active'));
      pill.classList.add('active');
      state.chartMode = pill.getAttribute('data-chart-mode') || 'categories';
      updateStats();
    });
  });

  filterPills.forEach(pill => {
    pill.addEventListener('click', () => {
      filterPills.forEach(p => p.classList.remove('active'));
      pill.classList.add('active');
      state.currentFilter = pill.getAttribute('data-filter');
      renderTransactions();
    });
  });

  if (categoryFilterSelect) {
    categoryFilterSelect.addEventListener('change', (e) => {
      state.categoryFilter = e.target.value;
      renderTransactions();
    });
  }

  if (searchInput) {
    if (initialSearch) searchInput.value = initialSearch;
    searchInput.addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      renderTransactions();
    });
    if (!transactionList) {
      searchInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          const q = searchInput.value.trim();
          window.location.href = q ? `transactions.html?q=${encodeURIComponent(q)}` : 'transactions.html';
        }
      });
    }
  }

  // Modal 1: Add / Edit Transaction Handlers
  function openTxModalForAdd() {
    if (!transactionModal) return;
    txEditId.value = '';
    if (transactionForm) transactionForm.reset();
    txModalTitle.textContent = 'Add New Transaction';
    txSubmitBtn.textContent = 'Save Transaction';
    transactionModal.classList.add('open');
  }

  function closeTxModal() {
    if (transactionModal) {
      transactionModal.classList.remove('open');
      if (transactionForm) transactionForm.reset();
      txEditId.value = '';
    }
  }

  if (openTransactionModalBtn) openTransactionModalBtn.addEventListener('click', openTxModalForAdd);
  if (closeTransactionModalBtn) closeTransactionModalBtn.addEventListener('click', closeTxModal);
  if (cancelTransactionModalBtn) cancelTransactionModalBtn.addEventListener('click', closeTxModal);

  if (transactionModal) {
    transactionModal.addEventListener('click', (e) => {
      if (e.target === transactionModal) closeTxModal();
    });
  }

  if (transactionForm) {
    transactionForm.addEventListener('submit', async (e) => {
      e.preventDefault();

      const desc = txDesc.value.trim();
      const enteredAmount = parseFloat(txAmount.value);
      const type = txType.value;
      const category = txCategory.value;

      if (!desc || isNaN(enteredAmount) || enteredAmount <= 0) {
        alert('Please provide a valid description and a positive amount.');
        return;
      }

      const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
      const newAmountUSD = enteredAmount / curr.rate;

      const editId = txEditId.value ? parseInt(txEditId.value, 10) : null;
      const dateStr = new Date().toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });

      if (editId) {
        const idx = state.transactions.findIndex(t => t.id === editId);
        if (idx !== -1) {
          state.transactions[idx] = {
            ...state.transactions[idx],
            desc,
            category,
            type,
            amountUSD: newAmountUSD
          };
          showToast(`Updated "${desc}" successfully.`);
        }
      } else {
        const newTx = {
          id: Date.now(),
          desc,
          category,
          type,
          amountUSD: newAmountUSD,
          date: dateStr,
          timestamp: Date.now()
        };
        state.transactions.unshift(newTx);
        showToast(`Added "${desc}" (${type === 'income' ? '+' : '-'}${formatMoney(newAmountUSD)})`);
      }

      updateStats();
      renderTransactions();
      await saveTransactions();
      await saveProfile();
      closeTxModal();
    });
  }

  // Modal 2: Edit Entered Amount & Limits Handlers
  function openProfileModal() {
    if (!profileModal) return;

    const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;

    if (inputStudentName) inputStudentName.value = state.profile.studentName;
    if (inputExactBalance) inputExactBalance.value = ((state.profile.enteredBalanceUSD || 0) * curr.rate).toFixed(curr.decimals);
    if (inputMonthlyBudget) inputMonthlyBudget.value = (state.profile.monthlyBudgetUSD * curr.rate).toFixed(curr.decimals);
    if (inputTuition) inputTuition.value = (state.profile.tuitionUSD * curr.rate).toFixed(curr.decimals);
    if (inputSavingsGoal) inputSavingsGoal.value = (state.profile.savingsGoalUSD * curr.rate).toFixed(curr.decimals);
    if (inputSavingsCurrent) inputSavingsCurrent.value = (state.profile.savingsCurrentUSD * curr.rate).toFixed(curr.decimals);

    profileModal.classList.add('open');
  }

  function closeProfileModal() {
    if (profileModal) profileModal.classList.remove('open');
  }

  if (openProfileModalBtn) openProfileModalBtn.addEventListener('click', openProfileModal);
  if (closeProfileModalBtn) closeProfileModalBtn.addEventListener('click', closeProfileModal);
  if (cancelProfileModalBtn) cancelProfileModalBtn.addEventListener('click', closeProfileModal);

  if (profileModal) {
    profileModal.addEventListener('click', (e) => {
      if (e.target === profileModal) closeProfileModal();
    });
  }

  if (profileForm) {
    profileForm.addEventListener('submit', async (e) => {
      e.preventDefault();

      const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
      const name = inputStudentName.value.trim() || state.profile.studentName;
      const enteredAmt = parseFloat(inputExactBalance.value);
      const mBudget = parseFloat(inputMonthlyBudget.value);
      const tuition = parseFloat(inputTuition.value);
      const sGoal = parseFloat(inputSavingsGoal.value);
      const sCurrent = parseFloat(inputSavingsCurrent.value);

      if (!isNaN(enteredAmt) && enteredAmt >= 0) state.profile.enteredBalanceUSD = enteredAmt / curr.rate;
      if (!isNaN(mBudget) && mBudget > 0) state.profile.monthlyBudgetUSD = mBudget / curr.rate;
      if (!isNaN(tuition) && tuition >= 0) state.profile.tuitionUSD = tuition / curr.rate;
      if (!isNaN(sGoal) && sGoal > 0) state.profile.savingsGoalUSD = sGoal / curr.rate;
      if (!isNaN(sCurrent) && sCurrent >= 0) state.profile.savingsCurrentUSD = sCurrent / curr.rate;
      state.profile.studentName = name;

      updateStats();
      await saveProfile();
      closeProfileModal();

      showToast(`Entered amount updated to ${formatMoney(state.profile.enteredBalanceUSD)}!`);
    });
  }

  // Budgets Page Inline Form Submission (budgets.html)
  if (budgetPageForm) {
    budgetPageForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;

      const name = bpStudentName?.value.trim() || state.profile.studentName;
      const enteredAmt = parseFloat(bpEnteredBalance?.value);
      const mBudget = parseFloat(bpMonthlyBudget?.value);
      const tuition = parseFloat(bpTuition?.value);
      const sGoal = parseFloat(bpSavingsGoal?.value);
      const sCurrent = parseFloat(bpSavingsCurrent?.value);

      if (!isNaN(enteredAmt) && enteredAmt >= 0) state.profile.enteredBalanceUSD = enteredAmt / curr.rate;
      if (!isNaN(mBudget) && mBudget > 0) state.profile.monthlyBudgetUSD = mBudget / curr.rate;
      if (!isNaN(tuition) && tuition >= 0) state.profile.tuitionUSD = tuition / curr.rate;
      if (!isNaN(sGoal) && sGoal > 0) state.profile.savingsGoalUSD = sGoal / curr.rate;
      if (!isNaN(sCurrent) && sCurrent >= 0) state.profile.savingsCurrentUSD = sCurrent / curr.rate;
      state.profile.studentName = name;

      updateStats();
      await saveProfile();
      showToast('Budgets & entered amount saved!');
    });
  }

  // Settings Page Profile Form Submission (settings.html)
  if (settingsProfileForm) {
    settingsProfileForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const newName = spStudentName?.value.trim();
      const newUni = spUniversity?.value.trim() || '';
      if (newName) state.profile.studentName = newName;
      state.profile.university = newUni;
      updateStats();
      await saveProfile();
      showToast('Student profile saved!');
    });
  }

  // Settings Page Change Password Form (settings.html)
  if (changePasswordForm) {
    changePasswordForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const currPass = cpCurrentPass?.value || '';
      const newPass = cpNewPass?.value || '';
      const confPass = cpConfirmPass?.value || '';

      if (newPass !== confPass) {
        alert('New passwords do not match.');
        return;
      }

      const res = await Auth.changePassword(currentUser.email, currPass, newPass);
      if (!res.success) {
        alert(res.error);
        return;
      }

      changePasswordForm.reset();
      showToast('Password updated securely!');
    });
  }

  // Settings Page Delete Account & Wipe Data Button
  if (deleteAccountBtn) {
    deleteAccountBtn.addEventListener('click', async () => {
      if (confirm('Permanently delete your account and wipe ALL personal & transaction data from this browser? This cannot be undone.')) {
        await Auth.deleteAccountAndData(currentUser);
        if (window.FinMateAuth && window.FinMateAuth._firebaseAuth) {
          window.FinMateAuth._firebaseAuth.signOut().catch(() => {});
        }
        window.location.replace('index.html');
      }
    });
  }

  // Export CSV Handler
  if (exportCsvBtn) {
    exportCsvBtn.addEventListener('click', () => {
      const curr = CURRENCIES[state.currentCurrency] || CURRENCIES.INR;
      const headers = ['Description', 'Category', 'Type', 'Date', `Amount (${state.currentCurrency})`];
      const rows = state.transactions.map(tx => {
        const amt = (tx.amountUSD * curr.rate).toFixed(curr.decimals);
        return [
          `"${String(tx.desc).replace(/"/g, '""')}"`,
          `"${String(tx.category).replace(/"/g, '""')}"`,
          tx.type,
          `"${String(tx.date).replace(/"/g, '""')}"`,
          amt
        ].join(',');
      });
      const csvContent = [headers.join(','), ...rows].join('\n');
      const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'student-finance-transactions.csv';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast('Exported transactions CSV!');
    });
  }

  // Load Sample Spends Button
  if (resetDataBtn) {
    resetDataBtn.addEventListener('click', async () => {
      if (confirm('Load sample ₹1,000 entered amount with Bus (₹13), Tea (₹15), and Things (₹50) spends?')) {
        state.profile = Object.assign({}, sampleProfile, {
          studentName: state.profile.studentName,
          university: state.profile.university
        });
        state.transactions = sampleTransactions.map(t => Object.assign({}, t));
        await setCurrency('INR');
        await saveProfile();
        await saveTransactions();
        showToast('Sample spends (Bus ₹13, Tea ₹15, Things ₹50) loaded.');
      }
    });
  }

  function showToast(message) {
    const container = document.getElementById('toastContainer');
    if (!container) return;

    const toast = document.createElement('div');
    toast.className = 'toast toast-success';
    toast.textContent = message;
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.animation = 'toastOut 0.3s forwards ease';
      setTimeout(() => {
        if (toast.parentElement) toast.parentElement.removeChild(toast);
      }, 300);
    }, 2800);
  }

  await setCurrency(state.currentCurrency);
};
