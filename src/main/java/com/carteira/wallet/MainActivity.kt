package com.carteira.wallet

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.os.Environment
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.lifecycleScope
import com.carteira.wallet.pqsb.PqsbQr
import com.carteira.wallet.pqsb.PqsbDerivation
import com.carteira.wallet.pqsb.PqsbScript
import com.carteira.wallet.pqsb.PqsbSignerClient
import com.carteira.wallet.pqsb.PqsbSignerConfig
import com.carteira.wallet.pqsb.PqsbSignerStore
import com.carteira.wallet.pqsb.PqsbStore
import com.carteira.wallet.pqsb.PqsbVault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import kotlin.math.ceil

class MainActivity : AppCompatActivity() {
    private var connecting = false

    private lateinit var setupPanel: LinearLayout
    private lateinit var walletPanel: LinearLayout
    private lateinit var mnemonicInput: EditText
    private lateinit var passphraseInput: EditText
    private lateinit var connectButton: Button
    private lateinit var btcBalance: TextView
    private lateinit var vaultStatus: TextView
    private lateinit var statusText: TextView
    private lateinit var walletsButton: Button
    private lateinit var cancelAddButton: Button
    private lateinit var topRow: View
    private lateinit var pqsbButton: Button
    private lateinit var exportLockButton: Button
    private lateinit var spendButton: Button
    private lateinit var receiveButton: Button

    private var pendingWalletName: String? = null

    private lateinit var lockOverlay: View
    private lateinit var lockPassword: EditText
    private lateinit var lockConfirm: EditText
    private lateinit var lockHint: TextView
    private lateinit var lockError: TextView
    private lateinit var lockSubmit: Button
    private lateinit var lockBiometric: Button
    private lateinit var lockForgot: TextView
    private var lockCreateMode = false

    override fun onStart() {
        super.onStart()
        if (!AppLock.isSet(this) || AppLock.shouldLock(this)) {
            if (lockOverlay.visibility != View.VISIBLE) showLock()
        } else if (lockOverlay.visibility != View.VISIBLE) {
            ensureSessionReady()
        }
    }

    override fun onStop() {
        AppLock.markLeft()
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        if (AppLock.isSet(this) && !AppLock.shouldLock(this) && lockOverlay.visibility != View.VISIBLE) {
            refreshWallet()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        AppSettings.applyTheme(this)
        super.onCreate(savedInstanceState)
        applyScreenshotPolicy()
        setContentView(R.layout.activity_main)

        setupPanel = findViewById(R.id.setupPanel)
        walletPanel = findViewById(R.id.walletPanel)
        mnemonicInput = findViewById(R.id.mnemonicInput)
        passphraseInput = findViewById(R.id.passphraseInput)
        connectButton = findViewById(R.id.connectButton)
        btcBalance = findViewById(R.id.btcBalance)
        vaultStatus = findViewById(R.id.vaultStatus)
        statusText = findViewById(R.id.statusText)
        walletsButton = findViewById(R.id.walletsButton)
        cancelAddButton = findViewById(R.id.cancelAddButton)
        topRow = findViewById(R.id.topRow)
        pqsbButton = findViewById(R.id.pqsbButton)
        exportLockButton = findViewById(R.id.exportLockButton)
        spendButton = findViewById(R.id.spendButton)
        receiveButton = findViewById(R.id.receiveButton)

        walletsButton.setOnClickListener { showWalletsDialog() }
        cancelAddButton.setOnClickListener { cancelAddWallet() }
        findViewById<Button>(R.id.optionsButton).setOnClickListener { showOptionsDialog() }
        connectButton.setOnClickListener {
            connectWallet(mnemonicInput.text.toString(), passphraseInput.text.toString())
        }
        pqsbButton.setOnClickListener { showPqsbDialog() }
        exportLockButton.setOnClickListener {
            chooseVault("Exportar backup do cofre") { showExportLockDialog(it.vault) }
        }
        spendButton.setOnClickListener {
            chooseVault("Enviar transação PQSB") { showPqsbSendDialog(it.vault) }
        }
        receiveButton.setOnClickListener {
            chooseVault("Receber Bitcoin") { showReceiveDialog(it.vault) }
        }

        setupLockUi()
        startAutoRefresh()
    }

    private fun startAutoRefresh() {
        lifecycleScope.launch {
            while (isActive) {
                delay(60_000L)
                if (AppLock.isSet(this@MainActivity) &&
                    !AppLock.shouldLock(this@MainActivity) &&
                    lockOverlay.visibility != View.VISIBLE
                ) {
                    refreshWallet()
                }
            }
        }
    }

    // ------------------------------------------------------------- carteiras

    private fun connectWallet(mnemonicText: String, passphrase: String) {
        if (connecting) return
        val mnemonic = mnemonicText.trim()
            .split(Regex("\\s+"))
            .filter { it.isNotBlank() }
        if (mnemonic.size !in setOf(12, 15, 18, 21, 24)) {
            toast("Informe 12, 15, 18, 21 ou 24 palavras BIP39.")
            return
        }

        val phrase = mnemonic.joinToString(" ")
        try {
            SeedStore.findExisting(this, phrase, passphrase)
        } catch (e: IllegalArgumentException) {
            toast(e.message ?: "Carteira duplicada.")
            setStatus(e.message ?: "Carteira duplicada.")
            return
        }

        connectButton.isEnabled = false
        connecting = true
        setStatus("Salvando carteira local...")
        lifecycleScope.launch {
            try {
                val entry = withContext(Dispatchers.IO) {
                    SeedStore.add(this@MainActivity, pendingWalletName.orEmpty(), phrase, passphrase)
                }
                withContext(Dispatchers.Main) {
                    pendingWalletName = null
                    mnemonicInput.text.clear()
                    passphraseInput.text.clear()
                    connectButton.isEnabled = true
                    cancelAddButton.visibility = View.GONE
                    setupPanel.visibility = View.GONE
                    walletPanel.visibility = View.VISIBLE
                    refreshWalletsButton()
                    setStatus("Carteira \"${entry.name}\" ativa.")
                    renderWallet()
                }
            } catch (error: Exception) {
                withContext(Dispatchers.Main) {
                    connecting = false
                    connectButton.isEnabled = true
                    val message = error.message ?: "Falha ao salvar a carteira."
                    setStatus(message)
                    toast(message)
                }
            }
        }
    }

    private fun refreshWalletsButton() {
        val all = SeedStore.list(this)
        val active = SeedStore.activeId(this)
        topRow.visibility = if (all.isEmpty() || lockOverlay.visibility == View.VISIBLE) View.GONE else View.VISIBLE
        val name = all.firstOrNull { it.id == active }?.name ?: "—"
        walletsButton.text = "Carteira: $name  ▾  (${all.size})"
    }

    private fun showWalletsDialog() {
        val all = SeedStore.list(this)
        val active = SeedStore.activeId(this)
        val labels = all.map { (if (it.id == active) "● " else "○ ") + it.name } + "+ Adicionar carteira"
        AlertDialog.Builder(this)
            .setTitle("Carteiras")
            .setItems(labels.toTypedArray()) { _, i ->
                if (i == all.size) startAddWallet() else showWalletActions(all[i], isActive = all[i].id == active)
            }
            .show()
    }

    private fun showWalletActions(entry: SeedStore.Entry, isActive: Boolean) {
        val options = buildList {
            if (!isActive) add("Usar esta carteira" to { switchWallet(entry.id) })
            add("Renomear" to {
                promptText("Renomear carteira", "Novo nome") { name ->
                    SeedStore.rename(this@MainActivity, entry.id, name)
                    refreshWalletsButton()
                }
            })
            add("Remover deste aparelho" to { confirmRemoveWallet(entry) })
        }
        AlertDialog.Builder(this)
            .setTitle(entry.name)
            .setItems(options.map { it.first }.toTypedArray()) { _, i -> options[i].second() }
            .show()
    }

    private fun startAddWallet() {
        promptText("Nova carteira", "Nome (ex.: Pessoal, PQSB)") { name ->
            pendingWalletName = name
            walletPanel.visibility = View.GONE
            setupPanel.visibility = View.VISIBLE
            cancelAddButton.visibility = View.VISIBLE
            setStatus("Cole as palavras da nova carteira. A carteira atual continua salva.")
        }
    }

    private fun cancelAddWallet() {
        pendingWalletName = null
        mnemonicInput.text.clear()
        passphraseInput.text.clear()
        cancelAddButton.visibility = View.GONE
        if (SeedStore.hasSeed(this)) {
            setupPanel.visibility = View.GONE
            walletPanel.visibility = View.VISIBLE
            setStatus("Carteira atual mantida.")
        }
    }

    private fun switchWallet(id: String) {
        if (id == SeedStore.activeId(this)) return
        SeedStore.setActive(this, id)
        setupPanel.visibility = View.GONE
        walletPanel.visibility = View.VISIBLE
        refreshWalletsButton()
        renderWallet()
    }

    private fun confirmRemoveWallet(entry: SeedStore.Entry) {
        AlertDialog.Builder(this)
            .setTitle("Remover \"${entry.name}\"?")
            .setMessage(
                "A seed desta carteira será apagada deste aparelho. Sem as palavras anotadas em outro lugar, " +
                    "os fundos dela ficam perdidos para sempre. O cofre PQSB associado também será apagado deste aparelho.",
            )
            .setNegativeButton("Cancelar", null)
            .setPositiveButton("Remover") { _, _ ->
                PqsbStore.clear(this, entry.id)
                SeedStore.remove(this, entry.id)
                refreshWalletsButton()
                if (SeedStore.hasSeed(this)) {
                    setupPanel.visibility = View.GONE
                    walletPanel.visibility = View.VISIBLE
                    renderWallet()
                } else {
                    setupPanel.visibility = View.VISIBLE
                    walletPanel.visibility = View.GONE
                    btcBalance.text = "0 sats"
                    vaultStatus.text = ""
                    setStatus("Nenhuma carteira salva.")
                }
            }
            .show()
    }

    // ------------------------------------------------------------- bloqueio

    private fun setupLockUi() {
        lockOverlay = findViewById(R.id.lockOverlay)
        lockPassword = findViewById(R.id.lockPassword)
        lockConfirm = findViewById(R.id.lockConfirm)
        lockHint = findViewById(R.id.lockHint)
        lockError = findViewById(R.id.lockError)
        lockSubmit = findViewById(R.id.lockSubmit)
        lockBiometric = findViewById(R.id.lockBiometric)
        lockForgot = findViewById(R.id.lockForgot)
        lockSubmit.setOnClickListener { submitLock() }
        lockBiometric.setOnClickListener { promptBiometric { finishUnlock(offerBiometric = false) } }
        lockForgot.setOnClickListener { confirmForgotPassword() }
        lockPassword.setOnEditorActionListener { _, _, _ ->
            if (!lockCreateMode) {
                submitLock()
                true
            } else {
                false
            }
        }
    }

    private fun showLock() {
        lockCreateMode = !AppLock.isSet(this)
        if (!lockCreateMode) AppLock.lockNow()
        lockOverlay.visibility = View.VISIBLE
        topRow.visibility = View.GONE
        lockPassword.text.clear()
        lockConfirm.text.clear()
        lockError.text = ""
        lockConfirm.visibility = if (lockCreateMode) View.VISIBLE else View.GONE
        lockHint.text = if (lockCreateMode) {
            "Crie uma senha para abrir o app (mínimo ${AppLock.MIN_LENGTH} caracteres)"
        } else {
            "Digite a senha"
        }
        lockSubmit.text = if (lockCreateMode) "Criar senha" else "Entrar"
        lockForgot.visibility = if (lockCreateMode) View.GONE else View.VISIBLE
        val bio = !lockCreateMode && AppLock.biometricEnabled(this) && AppLock.biometricAvailable(this)
        lockBiometric.visibility = if (bio) View.VISIBLE else View.GONE
        if (bio) lockOverlay.post { promptBiometric { finishUnlock(offerBiometric = false) } }
    }

    private fun submitLock() {
        val password = lockPassword.text.toString()
        if (lockCreateMode) {
            if (password.length < AppLock.MIN_LENGTH) {
                lockError.text = "A senha precisa ter pelo menos ${AppLock.MIN_LENGTH} caracteres."
                return
            }
            if (password != lockConfirm.text.toString()) {
                lockError.text = "As senhas não conferem."
                return
            }
            lockSubmit.isEnabled = false
            lifecycleScope.launch {
                withContext(Dispatchers.IO) { AppLock.setPassword(this@MainActivity, password) }
                lockSubmit.isEnabled = true
                finishUnlock(offerBiometric = true)
            }
            return
        }

        lockSubmit.isEnabled = false
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { AppLock.verify(this@MainActivity, password) }
            lockSubmit.isEnabled = true
            when (result) {
                is AppLock.Result.Ok -> finishUnlock(offerBiometric = false)
                is AppLock.Result.Wrong -> {
                    lockError.text = "Senha incorreta. ${result.failsLeftBeforeDelay} tentativa(s) antes de uma espera."
                    lockPassword.text.clear()
                }
                is AppLock.Result.Throttled -> {
                    lockError.text = "Muitas tentativas. Aguarde ${result.seconds} s."
                    lockPassword.text.clear()
                }
            }
        }
    }

    private fun finishUnlock(offerBiometric: Boolean) {
        AppLock.markUnlocked()
        lockPassword.text.clear()
        lockConfirm.text.clear()
        lockOverlay.visibility = View.GONE
        ensureSessionReady()
        if (offerBiometric && AppLock.biometricAvailable(this)) {
            AlertDialog.Builder(this)
                .setTitle("Usar digital?")
                .setMessage("Abrir o app com a digital (ou biometria do aparelho) em vez de digitar a senha. A senha continua valendo.")
                .setNegativeButton("Agora não", null)
                .setPositiveButton("Ativar") { _, _ ->
                    promptBiometric {
                        AppLock.setBiometricEnabled(this, true)
                        toast("Digital ativada.")
                    }
                }
                .show()
        }
    }

    private fun promptBiometric(onSuccess: () -> Unit) {
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = onSuccess()
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                        errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON &&
                        lockOverlay.visibility == View.VISIBLE
                    ) {
                        lockError.text = errString.toString()
                    }
                }
            },
        )
        prompt.authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle("PQSB Pocket Wallet")
                .setSubtitle("Confirme sua identidade")
                .setNegativeButtonText("Usar senha")
                .setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or
                        BiometricManager.Authenticators.BIOMETRIC_WEAK,
                )
                .build(),
        )
    }

    private fun confirmForgotPassword() {
        AlertDialog.Builder(this)
            .setTitle("Esqueci a senha")
            .setMessage(
                "A senha não pode ser recuperada. Para redefinir, o app apaga TODAS as carteiras e cofres deste aparelho. " +
                    "Só continue se tiver as palavras e o backup do lock.json anotados.",
            )
            .setNegativeButton("Cancelar", null)
            .setPositiveButton("Continuar") { _, _ ->
                promptText("Confirmação", "Digite APAGAR para confirmar") { typed ->
                    if (typed.trim() != "APAGAR") {
                        toast("Confirmação incorreta. Nada foi apagado.")
                        return@promptText
                    }
                    lifecycleScope.launch {
                        withContext(Dispatchers.IO) { AppLock.wipeEverything(this@MainActivity) }
                        setupPanel.visibility = View.VISIBLE
                        walletPanel.visibility = View.GONE
                        showLock()
                    }
                }
            }
            .show()
    }

    private fun ensureSessionReady() {
        lockOverlay.visibility = View.GONE
        refreshWalletsButton()
        if (SeedStore.hasSeed(this)) {
            setupPanel.visibility = View.GONE
            walletPanel.visibility = View.VISIBLE
            renderWallet()
        } else {
            setupPanel.visibility = View.VISIBLE
            walletPanel.visibility = View.GONE
        }
    }

    // ------------------------------------------------------------- opções

    private fun applyScreenshotPolicy() {
        if (AppSettings.screenshotsAllowed(this)) {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    private fun showOptionsDialog() {
        val id = SeedStore.activeId(this)
        val entry = SeedStore.list(this).firstOrNull { it.id == id }
        val items = mutableListOf<Pair<String, () -> Unit>>()
        if (entry != null) {
            items += "Detalhes da carteira" to { showWalletDetails(entry) }
            items += "Carteiras: trocar, adicionar, renomear" to { showWalletsDialog() }
            items += "Esquecer esta carteira" to { confirmRemoveWallet(entry) }
        } else {
            items += "Adicionar carteira" to { startAddWallet() }
        }

        val signerConfigured = PqsbSignerStore.load(this) != null
        items += "PQSB Signer: ${if (signerConfigured) "configurado" else "não configurado"} — tocar para configurar" to {
            showPqsbSignerSettingsDialog()
        }

        val shots = AppSettings.screenshotsAllowed(this)
        items += "Prints de tela: ${if (shots) "PERMITIDOS" else "bloqueados"} — tocar para ${if (shots) "bloquear" else "permitir"}" to {
            AppSettings.setScreenshotsAllowed(this, !shots)
            applyScreenshotPolicy()
            toast(if (!shots) "Prints permitidos. Cuidado: a tela mostra endereços e dados do cofre." else "Prints bloqueados.")
        }
        items += "Segurança: senha, digital, bloqueio" to { showSecurityDialog() }

        AlertDialog.Builder(this)
            .setTitle("Opções")
            .setItems(items.map { it.first }.toTypedArray()) { _, i -> items[i].second() }
            .setNegativeButton("Fechar", null)
            .show()
    }

    private fun showWalletDetails(entry: SeedStore.Entry) {
        val mnemonic = SeedStore.mnemonic(this, entry.id)
        val message = buildString {
            append("Nome: ${entry.name}\n")
            if (mnemonic != null) append("ID da carteira: ${SeedStore.walletId(mnemonic)}\n")
            append("Carteiras salvas neste aparelho: ${SeedStore.list(this@MainActivity).size}\n")
            append("Cofres PQSB derivados: ${PqsbStore.list(this@MainActivity, entry.id).size}")
        }
        AlertDialog.Builder(this).setTitle("Detalhes").setMessage(message).setPositiveButton("OK", null).show()
    }

    private fun showSecurityDialog() {
        val timeoutLabel = when (AppLock.timeoutMs(this)) {
            0L -> "ao sair do app"
            30_000L -> "após 30 s"
            60_000L -> "após 1 min"
            else -> "após 5 min"
        }
        val items = mutableListOf<Pair<String, () -> Unit>>()
        items += "Alterar senha" to { changePassword() }
        if (AppLock.biometricAvailable(this)) {
            val on = AppLock.biometricEnabled(this)
            items += "Digital: ${if (on) "ATIVADA" else "desativada"} — tocar para ${if (on) "desativar" else "ativar"}" to {
                if (on) {
                    AppLock.setBiometricEnabled(this, false)
                    toast("Digital desativada.")
                } else {
                    promptBiometric {
                        AppLock.setBiometricEnabled(this, true)
                        toast("Digital ativada.")
                    }
                }
            }
        }
        items += "Bloquear: $timeoutLabel" to { chooseLockTimeout() }
        items += "Bloquear agora" to {
            AppLock.lockNow()
            showLock()
        }
        AlertDialog.Builder(this)
            .setTitle("Segurança")
            .setItems(items.map { it.first }.toTypedArray()) { _, i -> items[i].second() }
            .show()
    }

    private fun chooseLockTimeout() {
        val options = listOf(
            "Ao sair do app" to 0L,
            "Após 30 segundos" to 30_000L,
            "Após 1 minuto" to 60_000L,
            "Após 5 minutos" to 300_000L,
        )
        AlertDialog.Builder(this)
            .setTitle("Bloquear o app")
            .setItems(options.map { it.first }.toTypedArray()) { _, i ->
                AppLock.setTimeoutMs(this, options[i].second)
                toast("Bloqueio: ${options[i].first.lowercase()}.")
            }
            .show()
    }

    private fun changePassword() {
        promptPassword("Senha atual") { current ->
            lifecycleScope.launch {
                val result = withContext(Dispatchers.IO) { AppLock.verify(this@MainActivity, current) }
                if (result !is AppLock.Result.Ok) {
                    toast(
                        if (result is AppLock.Result.Throttled) "Aguarde ${result.seconds} s."
                        else "Senha atual incorreta.",
                    )
                    return@launch
                }
                promptPassword("Nova senha (mínimo ${AppLock.MIN_LENGTH} caracteres)") { first ->
                    promptPassword("Repita a nova senha") { second ->
                        when {
                            first.length < AppLock.MIN_LENGTH -> toast("A senha precisa ter pelo menos ${AppLock.MIN_LENGTH} caracteres.")
                            first != second -> toast("As senhas não conferem.")
                            else -> lifecycleScope.launch {
                                withContext(Dispatchers.IO) { AppLock.setPassword(this@MainActivity, first) }
                                toast("Senha alterada.")
                            }
                        }
                    }
                }
            }
        }
    }

    private fun promptPassword(title: String, callback: (String) -> Unit) {
        val input = EditText(this).apply {
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        AlertDialog.Builder(this)
            .setTitle(title)
            .setView(input)
            .setPositiveButton("Continuar") { _, _ -> callback(input.text.toString()) }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    // ------------------------------------------------------------- PQSB

    private fun activeWalletId(): String? = SeedStore.activeId(this)

    private fun activeVaults(): List<PqsbStore.VaultEntry> {
        val id = activeWalletId() ?: return emptyList()
        return PqsbStore.list(this, id)
    }

    private fun chooseVault(title: String, callback: (PqsbStore.VaultEntry) -> Unit) {
        val entries = activeVaults()
        if (entries.isEmpty()) {
            showPqsbDialog()
            return
        }
        if (entries.size == 1) {
            callback(entries.first())
            return
        }
        val labels = entries.map { "#${it.index} · ${it.vault.address.take(24)}…" }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle(title)
            .setItems(labels) { _, i -> callback(entries[i]) }
            .show()
    }

    private fun renderWallet() {
        val id = activeWalletId()
        if (id == null) {
            setupPanel.visibility = View.VISIBLE
            walletPanel.visibility = View.GONE
            return
        }

        val entry = SeedStore.list(this).firstOrNull { it.id == id }
        val entries = activeVaults()
        if (entries.isEmpty()) {
            btcBalance.text = "0 sats"
            vaultStatus.text = "Nenhum cofre derivado"
            setStatus("Carteira ativa: ${entry?.name ?: "—"}")
            return
        }

        btcBalance.text = "…"
        vaultStatus.text = "${entries.size} cofre(s) derivado(s)"
        setStatus("Somando saldos dos cofres...")
        lifecycleScope.launch {
            val total = withContext(Dispatchers.IO) {
                entries.sumOf { entry ->
                    runCatching {
                        MempoolClient.addressUtxos(entry.vault.address).sumOf { it.valueSats }
                    }.getOrDefault(0L)
                }
            }
            withContext(Dispatchers.Main) {
                btcBalance.text = "$total sats"
                setStatus("Saldo PQSB atualizado.")
            }
        }
    }

    private fun refreshWallet() {
        if (activeWalletId() == null) {
            toast("Conecte uma carteira antes.")
            return
        }
        renderWallet()
    }

    private fun showPqsbDialog() {
        val walletId = activeWalletId() ?: run {
            toast("Conecte uma carteira antes de usar o cofre PQSB.")
            return
        }
        val entries = activeVaults()
        if (entries.isEmpty()) {
            AlertDialog.Builder(this)
                .setTitle("Criar cofre PQSB")
                .setMessage(
                    "Derive o cofre a partir da seed BIP39 + passphrase usando o padrão pqsb-pocket-v1.\n\n" +
                        "Ou, se quiser apenas testar, gere um cofre aleatório one-time.",
                )
                .setNegativeButton("Cancelar", null)
                .setNeutralButton("Gerar aleatório") { _, _ -> generateRandomPqsbVault(walletId) }
                .setPositiveButton("Derivar da seed") { _, _ -> derivePqsbVault(walletId) }
                .show()
        } else {
            val labels = entries.map { "#${it.index} · ${it.vault.address}" }.toMutableList()
            labels += "Derivar novo cofre"
            labels += "Gerar cofre aleatório"
            AlertDialog.Builder(this)
                .setTitle("Cofres PQSB")
                .setItems(labels.toTypedArray()) { _, i ->
                    when {
                        i < entries.size -> showPqsbInfo(entries[i])
                        i == entries.size -> derivePqsbVault(walletId)
                        else -> generateRandomPqsbVault(walletId)
                    }
                }
                .show()
        }
    }

    private fun derivePqsbVault(walletId: String) {
        val mnemonic = SeedStore.mnemonic(this, walletId)
        if (mnemonic.isNullOrBlank()) {
            toast("Conecte a carteira com a seed antes de derivar.")
            return
        }
        val passphrase = SeedStore.passphrase(this, walletId)
        val next = PqsbStore.nextIndex(this, walletId)
        promptText("Índice do cofre", "ex.: $next (vazio = próximo)") { text ->
            val raw = text.trim()
            val index = if (raw.isEmpty()) next else raw.toIntOrNull()
            if (index == null || index < 0) {
                toast("Informe um índice inteiro maior ou igual a zero.")
                return@promptText
            }
            setStatus("Derivando cofre PQSB #$index...")
            lifecycleScope.launch {
                try {
                    val vault = withContext(Dispatchers.IO) {
                        val seed = PqsbDerivation.seed(mnemonic, passphrase)
                        PqsbDerivation.derive(seed, index, "mainnet")
                    }
                    withContext(Dispatchers.IO) {
                        PqsbStore.save(this@MainActivity, walletId, index, vault)
                    }
                    withContext(Dispatchers.Main) {
                        setStatus("Cofre PQSB #$index derivado.")
                        renderWallet()
                        showPqsbInfo(PqsbStore.VaultEntry(index, vault, null))
                    }
                } catch (error: Exception) {
                    withContext(Dispatchers.Main) {
                        val message = error.message ?: "Falha ao derivar cofre PQSB."
                        setStatus(message)
                        toast(message)
                    }
                }
            }
        }
    }

    private fun generateRandomPqsbVault(walletId: String) {
        val index = PqsbStore.nextIndex(this, walletId)
        setStatus("Gerando cofre PQSB aleatório #$index...")
        lifecycleScope.launch {
            try {
                val vault = withContext(Dispatchers.IO) { PqsbVault.generate(bits = 80) }
                withContext(Dispatchers.IO) { PqsbStore.save(this@MainActivity, walletId, index, vault) }
                withContext(Dispatchers.Main) {
                    setStatus("Cofre PQSB aleatório #$index criado.")
                    renderWallet()
                    showPqsbInfo(PqsbStore.VaultEntry(index, vault, null))
                }
            } catch (error: Exception) {
                withContext(Dispatchers.Main) {
                    val message = error.message ?: "Falha ao criar cofre PQSB."
                    setStatus(message)
                    toast(message)
                }
            }
        }
    }

    private fun showPqsbInfo(entry: PqsbStore.VaultEntry) {
        setStatus("Consultando saldo do cofre #${entry.index}...")
        lifecycleScope.launch {
            val balance = withContext(Dispatchers.IO) {
                runCatching { MempoolClient.addressUtxos(entry.vault.address).sumOf { it.valueSats } }
                    .getOrDefault(0L)
            }
            withContext(Dispatchers.Main) {
                showPqsbInfo(entry, balance)
            }
        }
    }

    private fun showPqsbInfo(entry: PqsbStore.VaultEntry, balanceSats: Long) {
        val spentText = entry.spentTxid?.let { "gasto em ${it.take(18)}…" } ?: "não gasto"
        val signerConfigured = PqsbSignerStore.load(this) != null
        val actions = mutableListOf<Pair<String, () -> Unit>>()
        actions += "Copiar endereço" to { copyToClipboard(entry.vault.address) }
        actions += "Receber Bitcoin" to { showReceiveDialog(entry.vault) }
        actions += "Enviar transação PQSB (QR, arquivo ou IA)" to { showPqsbSendDialog(entry.vault) }
        actions += "Assinar e transmitir via PQSB Signer" to {
            if (signerConfigured) {
                startPqsbSignerSpend(entry.index, entry.vault)
            } else {
                toast("Configure o PQSB Signer antes de usar esta opção.")
                showPqsbSignerSettingsDialog()
            }
        }
        actions += "Exportar backup do cofre" to { showExportLockDialog(entry.vault) }
        actions += "Remover este cofre do aparelho" to {
            PqsbStore.remove(this, activeWalletId().orEmpty(), entry.index)
            renderWallet()
            toast("Cofre #${entry.index} removido deste aparelho.")
        }

        showActionDialog(
            "Cofre PQSB #${entry.index}",
            "Endereço:\n${entry.vault.address}\n\n" +
                "Saldo neste endereço: $balanceSats sats\n" +
                "Script: ${entry.vault.script.size} bytes · ${PqsbScript.countOps(entry.vault.script)} operações\n" +
                "Status: $spentText\n" +
                "PQSB Signer: ${if (signerConfigured) "configurado" else "não configurado"}\n\n" +
                "Aviso: cofre one-time. O lock.json contém os segredos de gasto; não compartilhe.",
            actions,
        )
    }

    private fun showReceiveDialog(vault: PqsbVault) {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(12, 12, 12, 12)
        }
        val image = ImageView(this).apply {
            setBackgroundColor(Color.WHITE)
            adjustViewBounds = true
            scaleType = ImageView.ScaleType.FIT_CENTER
            setImageBitmap(PqsbQr.bitmap(vault.address))
        }
        val label = TextView(this).apply {
            text = vault.address
            setTextIsSelectable(true)
            setTextColor(getColor(R.color.bone))
            setPadding(0, 12, 0, 0)
        }
        root.addView(image, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        root.addView(label, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        AlertDialog.Builder(this)
            .setTitle("Receber Bitcoin")
            .setView(root)
            .setPositiveButton("Copiar") { _, _ -> copyToClipboard(vault.address) }
            .setNegativeButton("Fechar", null)
            .show()
    }

    private fun showExportLockDialog(vault: PqsbVault) {
        val options = listOf(
            "Copiar lock.json" to {
                copyToClipboard(vault.exportLockJson())
                setStatus("lock.json copiado. Guarde com cuidado.")
            },
            "Salvar lock.json" to { saveLockFile(vault) },
            "Pacote para IA" to {
                copyToClipboard(pqsbAiInstructions(vault))
                setStatus("Pacote PQSB para IA copiado.")
                toast("Pacote PQSB para IA copiado.")
            },
        )
        showActionDialog(
            "Backup do cofre",
            "O lock.json contém os segredos de gasto. Trate como uma chave privada.",
            options,
        )
    }

    private fun saveLockFile(vault: PqsbVault) {
        val dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: filesDir
        dir.mkdirs()
        val file = File(dir, "pqsb-lock-${vault.address.take(12)}.json")
        file.writeText(vault.exportLockJson(), Charsets.UTF_8)
        val shareIntent = Intent(Intent.ACTION_SEND).apply {
            type = "application/json"
            putExtra(Intent.EXTRA_STREAM, fileUri(file))
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        AlertDialog.Builder(this)
            .setTitle("Lock salvo")
            .setMessage("Arquivo:\n${file.absolutePath}\n\nGuarde em um local offline e cifrado.")
            .setPositiveButton("Compartilhar") { _, _ ->
                runCatching { startActivity(Intent.createChooser(shareIntent, "Compartilhar lock PQSB")) }
                    .onFailure { toast("Nenhum app disponível para compartilhar o arquivo.") }
            }
            .setNegativeButton("Fechar", null)
            .show()
    }

    private fun startPqsbSignerSpend(index: Int, vault: PqsbVault) {
        val walletId = activeWalletId() ?: return
        if (PqsbStore.load(this, walletId, index)?.spentTxid != null) {
            toast("Este cofre já foi marcado como gasto neste aparelho.")
            return
        }
        val config = PqsbSignerStore.load(this) ?: run {
            toast("Configure o PQSB Signer antes de gastar.")
            showPqsbSignerSettingsDialog()
            return
        }

        setStatus("Consultando UTXO do cofre PQSB...")
        lifecycleScope.launch {
            try {
                val utxo = withContext(Dispatchers.IO) {
                    MempoolClient.addressUtxos(vault.address).firstOrNull()
                }
                withContext(Dispatchers.Main) {
                    if (utxo == null) {
                        setStatus("O cofre PQSB ainda não tem UTXO para gastar.")
                        toast("O cofre PQSB ainda não tem UTXO para gastar.")
                        return@withContext
                    }
                    promptPqsbSignerDestination(index, vault, config, utxo)
                }
            } catch (error: Exception) {
                withContext(Dispatchers.Main) {
                    val message = error.message ?: "Falha ao consultar o cofre PQSB."
                    setStatus(message)
                    toast(message)
                }
            }
        }
    }

    private fun promptPqsbSignerDestination(
        index: Int,
        vault: PqsbVault,
        config: PqsbSignerConfig,
        utxo: MempoolClient.UtxoInfo,
    ) {
        promptText("Destino", "Endereço Bitcoin de destino (bc1...)") { destination ->
            val normalized = destination.trim()
            if (!normalized.startsWith("bc1") && !normalized.startsWith("1") && !normalized.startsWith("3")) {
                toast("Informe um endereço Bitcoin válido.")
                return@promptText
            }
            promptPqsbSignerFee(index, vault, config, utxo, normalized)
        }
    }

    private fun promptPqsbSignerFee(
        index: Int,
        vault: PqsbVault,
        config: PqsbSignerConfig,
        utxo: MempoolClient.UtxoInfo,
        destination: String,
    ) {
        val recommended = runCatching {
            ceil(MempoolClient.feeRate() * 650.0).toLong().coerceAtLeast(1L)
        }.getOrDefault(650L)
        val input = EditText(this).apply {
            setSingleLine(true)
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
            setText(recommended.toString())
        }
        AlertDialog.Builder(this)
            .setTitle("Taxa do gasto PQSB")
            .setMessage("O gasto PQSB costuma ter alguns milhares de vB de witness. Taxa muito baixa pode não ser transmitida.")
            .setView(input)
            .setPositiveButton("Continuar") { _, _ ->
                val feeSats = input.text.toString().toLongOrNull()
                if (feeSats == null || feeSats <= 0L) {
                    toast("Informe uma taxa em sats maior que zero.")
                    return@setPositiveButton
                }
                if (feeSats >= utxo.valueSats) {
                    toast("A taxa precisa ser menor que o valor do UTXO.")
                    return@setPositiveButton
                }
                confirmPqsbSignerSpend(index, vault, config, utxo, destination, feeSats)
            }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    private fun confirmPqsbSignerSpend(
        index: Int,
        vault: PqsbVault,
        config: PqsbSignerConfig,
        utxo: MempoolClient.UtxoInfo,
        destination: String,
        feeSats: Long,
    ) {
        val received = utxo.valueSats - feeSats
        AlertDialog.Builder(this)
            .setTitle("Confirmar gasto no PQSB Signer")
            .setMessage(
                "Destino: $destination\n" +
                    "UTXO: ${utxo.txid.take(18)}…:${utxo.vout} (${utxo.valueSats} sats)\n" +
                    "Taxa: $feeSats sats\n" +
                    "O destino recebe: $received sats\n\n" +
                    "O app enviará o lock para ${config.normalizedUrl()} e pedirá a assinatura. " +
                    "O servidor pode levar alguns minutos na busca.",
            )
            .setNegativeButton("Cancelar", null)
            .setPositiveButton("Assinar e transmitir") { _, _ ->
                executePqsbSignerSpend(index, vault, config, utxo, destination, feeSats)
            }
            .show()
    }

    private fun executePqsbSignerSpend(
        index: Int,
        vault: PqsbVault,
        config: PqsbSignerConfig,
        utxo: MempoolClient.UtxoInfo,
        destination: String,
        feeSats: Long,
    ) {
        val walletId = activeWalletId() ?: return
        val vaultId = "pqsb_${walletId.take(24)}_$index"
        val outpoint = "${utxo.txid}:${utxo.vout}"
        setStatus("Enviando lock para o PQSB Signer...")
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    PqsbSignerClient.uploadVault(config, vaultId, vault.exportLockJson())
                }
                withContext(Dispatchers.Main) {
                    setStatus("Pedindo assinatura ao PQSB Signer... isso pode demorar.")
                }
                val txid = withContext(Dispatchers.IO) {
                    PqsbSignerClient.spend(
                        config = config,
                        vaultId = vaultId,
                        outpoint = outpoint,
                        amountSats = utxo.valueSats,
                        destination = destination,
                        feeSats = feeSats,
                    )
                }
                withContext(Dispatchers.IO) {
                    PqsbStore.markSpent(this@MainActivity, walletId, index, txid)
                }
                withContext(Dispatchers.Main) {
                    setStatus("Cofre PQSB gasto: ${txid.take(18)}…")
                    renderWallet()
                    showResultDialog("PQSB Signer", "Transação transmitida:\n$txid")
                }
            } catch (error: Exception) {
                withContext(Dispatchers.Main) {
                    val message = error.message ?: "Falha no PQSB Signer."
                    setStatus(message)
                    toast(message)
                }
            }
        }
    }

    private fun showPqsbSignerSettingsDialog() {
        val existing = PqsbSignerStore.load(this)
        val urlInput = EditText(this).apply {
            hint = "https://pqsb-signer.exemplo.com"
            setSingleLine(true)
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_URI
            setText(existing?.url)
        }
        val tokenInput = EditText(this).apply {
            hint = "Token de autorização"
            setSingleLine(true)
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            setText(existing?.token)
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(12, 8, 12, 0)
            addView(urlInput, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
            addView(tokenInput, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = 12 })
        }

        fun saveIfValid(test: Boolean) {
            val url = urlInput.text.toString().trim()
            val token = tokenInput.text.toString().trim()
            if (url.isBlank() || token.isBlank()) {
                toast("Preencha URL e token.")
                return
            }
            if (!url.startsWith("https://")) {
                toast("Use HTTPS para não expor o token.")
                return
            }
            val config = PqsbSignerConfig(url, token)
            if (test) {
                setStatus("Testando o PQSB Signer...")
                lifecycleScope.launch {
                    val ok = withContext(Dispatchers.IO) {
                        runCatching { PqsbSignerClient.health(config) }.isSuccess
                    }
                    withContext(Dispatchers.Main) {
                        if (ok) {
                            withContext(Dispatchers.IO) { PqsbSignerStore.save(this@MainActivity, config) }
                            setStatus("PQSB Signer configurado e respondendo.")
                            toast("PQSB Signer configurado e respondendo.")
                        } else {
                            setStatus("PQSB Signer não respondeu.")
                            toast("Não foi possível falar com o PQSB Signer. Confira a URL e o túnel TLS.")
                        }
                    }
                }
            } else {
                PqsbSignerStore.save(this, config)
                setStatus("PQSB Signer configurado.")
                toast("PQSB Signer configurado.")
            }
        }

        AlertDialog.Builder(this)
            .setTitle("Configurar PQSB Signer")
            .setMessage("Use o seu próprio servidor PQSB Signer. O token fica cifrado no Android Keystore.")
            .setView(root)
            .setPositiveButton("Testar e salvar") { _, _ -> saveIfValid(true) }
            .setNeutralButton("Salvar sem testar") { _, _ -> saveIfValid(false) }
            .setNegativeButton(if (existing == null) "Cancelar" else "Apagar") { _, _ ->
                if (existing != null) {
                    PqsbSignerStore.clear(this)
                    setStatus("PQSB Signer removido.")
                    toast("PQSB Signer removido.")
                }
            }
            .show()
    }

    private fun showPqsbSendDialog(vault: PqsbVault) {
        AlertDialog.Builder(this)
            .setTitle("Atenção: envio do saldo inteiro")
            .setMessage(
                "O gasto PQSB envia TODO o saldo do cofre selecionado, " +
                    "descontando apenas a taxa de mineração. O destino recebe " +
                    "o valor total do UTXO menos a taxa.",
            )
            .setNegativeButton("Cancelar", null)
            .setPositiveButton("Continuar") { _, _ ->
                promptPqsbSendDestination(vault)
            }
            .show()
    }

    private fun promptPqsbSendDestination(vault: PqsbVault) {
        promptText("Destino", "Endereço Bitcoin de destino") { destination ->
            val normalized = destination.trim()
            if (normalized.isBlank()) {
                toast("Informe o endereço de destino.")
                return@promptText
            }
            if (!normalized.startsWith("bc1") && !normalized.startsWith("1") && !normalized.startsWith("3")) {
                toast("Informe um endereço Bitcoin válido.")
                return@promptText
            }
            promptAmount("Taxa em sat/vB", decimal = true) { feeRateText ->
                val feeRate = feeRateText.toDoubleOrNull()
                if (feeRate == null || feeRate <= 0.0) {
                    toast("Informe uma taxa válida em sat/vB.")
                    return@promptAmount
                }
                setStatus("Montando pedido PQSB...")
                lifecycleScope.launch {
                    try {
                        val (payload, utxo) = withContext(Dispatchers.IO) {
                            buildPqsbSpendPayload(vault, normalized, feeRate)
                        }
                        withContext(Dispatchers.Main) {
                            setStatus("Pedido PQSB pronto.")
                            showPqsbSendExportOptions(vault, payload, utxo)
                        }
                    } catch (error: Exception) {
                        withContext(Dispatchers.Main) {
                            val message = error.message ?: "Falha ao montar pedido PQSB."
                            setStatus(message)
                            toast(message)
                        }
                    }
                }
            }
        }
    }

    private fun buildPqsbSpendPayload(
        vault: PqsbVault,
        destination: String,
        feeRate: Double,
    ): Pair<String, MempoolClient.UtxoInfo> {
        val utxos = MempoolClient.addressUtxos(vault.address)
        if (utxos.isEmpty()) error("Nenhum UTXO encontrado para o cofre.")
        val utxo = utxos.first()
        val fundingHex = MempoolClient.txHex(utxo.txid).trim()
        val estimatedFeeSats = ceil(feeRate * 650.0).toLong().coerceAtLeast(1L)
        val payload = JSONObject()
            .put("type", "pqsb_spend_request")
            .put("lock", JSONObject(vault.exportLockJson()))
            .put("destination", destination)
            .put("fee_rate_sat_vb", feeRate)
            .put("estimated_fee_sats", estimatedFeeSats)
            .put("outpoint", "${utxo.txid}:${utxo.vout}")
            .put("amount_sats", utxo.valueSats)
            .put("funding_hex", fundingHex)
            .toString()
        return payload to utxo
    }

    private fun showPqsbSendExportOptions(
        vault: PqsbVault,
        payload: String,
        utxo: MempoolClient.UtxoInfo,
    ) {
        val options = listOf(
            "QR Code" to { showPqsbQrFrames(payload) },
            "Salvar arquivo" to { savePqsbSpendRequestToFile(payload, utxo) },
            "Pacote para IA" to {
                copyToClipboard(pqsbSpendAiInstructions(vault, payload, utxo))
                setStatus("Pacote PQSB para IA copiado.")
                toast("Pacote PQSB para IA copiado.")
            },
        )
        showActionDialog(
            "Exportar transação PQSB",
            "Escolha como levar este pedido ao signer. O QR usa frames; o arquivo é o JSON completo do pedido.",
            options,
        )
    }

    private fun savePqsbSpendRequestToFile(payload: String, utxo: MempoolClient.UtxoInfo) {
        val dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: filesDir
        dir.mkdirs()
        val file = File(dir, "pqsb-spend-${utxo.txid.take(12)}-${utxo.vout}.json")
        file.writeText(payload, Charsets.UTF_8)
        val shareIntent = Intent(Intent.ACTION_SEND).apply {
            type = "application/json"
            putExtra(Intent.EXTRA_STREAM, fileUri(file))
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        AlertDialog.Builder(this)
            .setTitle("Pedido PQSB salvo")
            .setMessage("Arquivo:\n${file.absolutePath}\n\nVocê pode compartilhar com o signer offline ou salvar em outro lugar.")
            .setPositiveButton("Compartilhar") { _, _ ->
                runCatching { startActivity(Intent.createChooser(shareIntent, "Compartilhar pedido PQSB")) }
                    .onFailure { toast("Nenhum app disponível para compartilhar o arquivo.") }
            }
            .setNegativeButton("Fechar", null)
            .show()
    }

    private fun fileUri(file: File): Uri =
        FileProvider.getUriForFile(this, "${BuildConfig.APPLICATION_ID}.fileprovider", file)

    private fun pqsbSpendAiInstructions(
        vault: PqsbVault,
        payload: String,
        utxo: MempoolClient.UtxoInfo,
    ): String {
        val data = JSONObject(payload)
        val destination = data.getString("destination")
        val estimatedFee = data.getLong("estimated_fee_sats")
        val lock = vault.exportLockJson()
        val vaultId = "pqsb_${activeWalletId().orEmpty().take(24)}"
        val outpoint = "${utxo.txid}:${utxo.vout}"
        return """
            # Pacote para gastar este cofre PQSB

            ## 1. Pedido de transação

            Salve como `pqsb-spend-request.json`:

            ```json
            $payload
            ```

            ## 2. Lock separado

            Salve como `lock.json`:

            ```json
            $lock
            ```

            ## 3. Use um signer self-hosted

            Repositório:
            https://github.com/FelipeCOjeda/pqsb-signer

            Suba o lock:

            ```bash
            curl -X POST https://SEU_SIGNER/vaults \
              -H "Authorization: Bearer SEU_TOKEN" \
              -H "Content-Type: application/json" \
              -d '{"vault_id":"$vaultId","lock":'"$lock"'}'
            ```

            Peça a assinatura:

            ```bash
            curl -X POST https://SEU_SIGNER/vaults/$vaultId/spend \
              -H "Authorization: Bearer SEU_TOKEN" \
              -H "Content-Type: application/json" \
              -d '{
                "outpoint": "$outpoint",
                "amount_sats": ${utxo.valueSats},
                "destination": "$destination",
                "fee_sats": $estimatedFee
              }'
            ```

            ## Segurança

            - O lock contém os segredos de gasto.
            - Use somente um signer controlado por você.
            - Apague os arquivos depois da confirmação.
        """.trimIndent()
    }

    private fun showPqsbQrFrames(payload: String) {
        val frames = PqsbQr.frames(payload)
        var current = 0
        val image = ImageView(this)
        image.setBackgroundColor(Color.WHITE)
        image.adjustViewBounds = true
        image.scaleType = ImageView.ScaleType.FIT_CENTER
        val label = TextView(this)
        val nextButton = Button(this)

        fun render() {
            val frame = frames[current]
            image.setImageBitmap(PqsbQr.bitmap(frame.text))
            label.text = "Frame ${current + 1}/${frames.size}"
            nextButton.text = if (current + 1 >= frames.size) "Recomeçar" else "Próximo"
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(12, 12, 12, 12)
            addView(image, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                gravity = android.view.Gravity.CENTER_HORIZONTAL
            })
            addView(label, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = 12
            })
            addView(nextButton, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = 12
            })
        }

        nextButton.setOnClickListener {
            current = (current + 1) % frames.size
            render()
        }
        render()

        AlertDialog.Builder(this)
            .setTitle("QR Airgap PQSB")
            .setView(root)
            .setNegativeButton("Fechar", null)
            .show()
    }

    private fun pqsbAiInstructions(vault: PqsbVault): String {
        val lock = vault.exportLockJson()
        return """
            # Instruções para gastar este cofre PQSB

            ## 1. Salve o lock.json

            Salve o conteúdo abaixo em um arquivo chamado `lock.json`.

            ```json
            $lock
            ```

            ## 2. Localize o signer no GitHub

            Repositório:
            https://github.com/FelipeCOjeda/pqsb-signer

            Se necessário, autentique-se com:
            gh auth login

            ## 3. Suba o signer

            ```bash
            git clone https://github.com/FelipeCOjeda/pqsb-signer.git
            cd pqsb-signer
            npm install
            cp .env.example .env
            ```

            Gere um token e configure `API_TOKEN` no `.env`:

            ```bash
            openssl rand -hex 32
            npm start
            ```

            ## 4. Envie o lock para o signer

            ```bash
            curl -X POST http://127.0.0.1:8787/vaults \
              -H "Authorization: Bearer SEU_TOKEN" \
              -H "Content-Type: application/json" \
              -d '{"vault_id":"cofre1","lock":'"$lock"'}'
            ```

            ## 5. Descubra o UTXO do cofre

            Endereço deste cofre:
            ${vault.address}

            Consulte o UTXO em:
            https://mempool.space/address/${vault.address}

            Use `txid:vout` e `amount_sats` retornados pela API para montar o gasto.

            ## 6. Peça a assinatura

            ```bash
            curl -X POST http://127.0.0.1:8787/vaults/cofre1/spend \
              -H "Authorization: Bearer SEU_TOKEN" \
              -H "Content-Type: application/json" \
              -d '{
                "outpoint": "TXID:VOUT",
                "amount_sats": 0,
                "destination": "bc1...",
                "fee_sats": 1072
              }'
            ```

            A resposta contém o `txid`.

            ## Segurança

            - Este documento contém os segredos de gasto.
            - Use somente um signer self-hosted controlado por você.
            - Não compartilhe o lock.json publicamente.
            - Apague o lock.json e o pacote depois da confirmação.
        """.trimIndent()
    }

    // ------------------------------------------------------------- utilidades

    private fun showResultDialog(title: String, content: String) {
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(content)
            .setPositiveButton("Copiar") { _, _ -> copyToClipboard(content) }
            .setNegativeButton("Fechar", null)
            .show()
    }

    private fun showActionDialog(
        title: String,
        message: String?,
        actions: List<Pair<String, () -> Unit>>,
    ) {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(12, 8, 12, 0)
        }
        if (!message.isNullOrBlank()) {
            root.addView(TextView(this).apply {
                text = message
                setTextColor(getColor(R.color.bone_muted))
                textSize = 14f
            })
        }
        val dialogRef = arrayOfNulls<AlertDialog>(1)
        actions.forEach { (label, action) ->
            root.addView(Button(this, null, R.style.CarteiraButton).apply {
                text = label
                setOnClickListener {
                    dialogRef[0]?.dismiss()
                    action()
                }
            }, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 12 })
        }
        dialogRef[0] = AlertDialog.Builder(this)
            .setTitle(title)
            .setView(root)
            .setNegativeButton("Fechar", null)
            .show()
    }

    private fun promptText(title: String, hint: String, callback: (String) -> Unit) {
        val input = EditText(this).apply {
            this.hint = hint
            setSingleLine(true)
        }
        AlertDialog.Builder(this)
            .setTitle(title)
            .setView(input)
            .setPositiveButton("Continuar") { _, _ -> callback(input.text.toString()) }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    private fun promptAmount(hint: String, decimal: Boolean = false, callback: (String) -> Unit) {
        val input = EditText(this).apply {
            this.hint = hint
            setSingleLine(true)
            inputType = android.text.InputType.TYPE_CLASS_NUMBER or
                if (decimal) android.text.InputType.TYPE_NUMBER_FLAG_DECIMAL else 0
        }
        AlertDialog.Builder(this)
            .setTitle("Valor")
            .setView(input)
            .setPositiveButton("Continuar") { _, _ -> callback(input.text.toString()) }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    private fun copyToClipboard(text: String) {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("PQSB Pocket Wallet", text))
        toast("Copiado.")
    }

    private fun setStatus(text: String) {
        statusText.text = text
    }

    private fun toast(text: String) {
        Toast.makeText(this, text, Toast.LENGTH_LONG).show()
    }
}
