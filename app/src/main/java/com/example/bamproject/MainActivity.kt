package com.example.bamproject

import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.example.bamproject.crypto.KeystoreCrypto
import com.example.bamproject.crypto.PasswordExportCrypto
import java.io.File

class MainActivity : ComponentActivity() {

    private val keystoreCrypto = KeystoreCrypto()
    private val passwordCrypto = PasswordExportCrypto()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val notesFile = File(filesDir, "notes.enc")

        setContent {
            MaterialTheme {
                var noteText by rememberSaveable { mutableStateOf("") }
                var messageDialog by remember { mutableStateOf<String?>(null) }

                var passwordDialogTitle by remember { mutableStateOf<String?>(null) }
                var passwordDialogOnOk by remember { mutableStateOf<((CharArray) -> Unit)?>(null) }

                fun showMsg(msg: String) {
                    messageDialog = msg
                }

                fun askPassword(title: String, onOk: (CharArray) -> Unit) {
                    passwordDialogTitle = title
                    passwordDialogOnOk = onOk
                }

                val exportLauncher =
                    rememberLauncherForActivityResult(
                        ActivityResultContracts.CreateDocument("application/octet-stream")
                    ) { uri: Uri? ->
                        if (uri != null) {
                            askPassword("Hasło do eksportu") { pwd ->
                                try {
                                    val plaintext =
                                        if (notesFile.exists()) {
                                            keystoreCrypto.decrypt(notesFile.readBytes())
                                        } else {
                                            noteText.toByteArray(Charsets.UTF_8)
                                        }

                                    val exported =
                                        passwordCrypto.encryptForExport(plaintext, pwd)

                                    contentResolver.openOutputStream(uri, "wt")!!.use {
                                        it.write(exported)
                                    }
                                    showMsg("Wyeksportowano.")
                                } catch (e: Exception) {
                                    showMsg("Błąd eksportu: ${e.message}")
                                } finally {
                                    pwd.fill('\u0000')
                                }
                            }
                        }
                    }

                val importLauncher =
                    rememberLauncherForActivityResult(
                        ActivityResultContracts.OpenDocument()
                    ) { uri: Uri? ->
                        if (uri != null) {
                            askPassword("Hasło do importu") { pwd ->
                                try {
                                    val blob =
                                        contentResolver.openInputStream(uri)!!.use { it.readBytes() }

                                    val plaintext =
                                        passwordCrypto.decryptFromExport(blob, pwd)

                                    noteText = plaintext.toString(Charsets.UTF_8)

                                    val localBlob = keystoreCrypto.encrypt(plaintext)
                                    notesFile.writeBytes(localBlob)

                                    showMsg("Zaimportowano i zapisano lokalnie.")
                                } catch (e: Exception) {
                                    showMsg("Błąd importu (złe hasło lub plik): ${e.message}")
                                } finally {
                                    pwd.fill('\u0000')
                                }
                            }
                        }
                    }

                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(16.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        OutlinedTextField(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(160.dp),
                            value = noteText,
                            onValueChange = { noteText = it },
                            label = { Text("Notatki") },
                            minLines = 10
                        )

                        Button(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                if (!notesFile.exists()) {
                                    showMsg("Brak zapisanych danych.")
                                    return@Button
                                }
                                try {
                                    val plaintext = keystoreCrypto.decrypt(notesFile.readBytes())
                                    noteText = plaintext.toString(Charsets.UTF_8)
                                    showMsg("Wczytano.")
                                } catch (e: Exception) {
                                    showMsg("Błąd wczytywania/odszyfrowania: ${e.message}")
                                }
                            }
                        ) { Text("Wczytaj") }

                        Button(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                try {
                                    val blob =
                                        keystoreCrypto.encrypt(noteText.toByteArray(Charsets.UTF_8))
                                    notesFile.writeBytes(blob)
                                    showMsg("Zapisano.")
                                } catch (e: Exception) {
                                    showMsg("Błąd zapisu/szyfrowania: ${e.message}")
                                }
                            }
                        ) { Text("Zapisz") }

                        Button(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = { exportLauncher.launch("secure-notes-export.sne") }
                        ) { Text("Eksport (hasło)") }

                        Button(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = { importLauncher.launch(arrayOf("*/*")) }
                        ) { Text("Import (hasło)") }

                        Button(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                try {
                                    if (notesFile.exists()) notesFile.delete()
                                    keystoreCrypto.deleteKey()
                                    noteText = ""
                                    showMsg("Usunięto plik i klucz z Keystore.")
                                } catch (e: Exception) {
                                    showMsg("Błąd czyszczenia: ${e.message}")
                                }
                            }
                        ) { Text("Wyczyść (usuń plik + klucz)") }
                    }

                    if (messageDialog != null) {
                        AlertDialog(
                            onDismissRequest = { messageDialog = null },
                            title = { Text("Informacja") },
                            text = { Text(messageDialog!!) },
                            confirmButton = {
                                TextButton(onClick = { messageDialog = null }) {
                                    Text("OK")
                                }
                            }
                        )
                    }

                    if (passwordDialogTitle != null && passwordDialogOnOk != null) {
                        var pwdText by remember { mutableStateOf("") }

                        AlertDialog(
                            onDismissRequest = {
                                passwordDialogTitle = null
                                passwordDialogOnOk = null
                                pwdText = ""
                            },
                            title = { Text(passwordDialogTitle!!) },
                            text = {
                                OutlinedTextField(
                                    value = pwdText,
                                    onValueChange = { pwdText = it },
                                    label = { Text("Hasło") },
                                    visualTransformation = PasswordVisualTransformation()
                                )
                            },
                            confirmButton = {
                                TextButton(
                                    onClick = {
                                        val cb = passwordDialogOnOk
                                        passwordDialogTitle = null
                                        passwordDialogOnOk = null

                                        val chars = pwdText.toCharArray()
                                        pwdText = ""
                                        cb?.invoke(chars)
                                    }
                                ) { Text("OK") }
                            },
                            dismissButton = {
                                TextButton(
                                    onClick = {
                                        passwordDialogTitle = null
                                        passwordDialogOnOk = null
                                        pwdText = ""
                                    }
                                ) { Text("Anuluj") }
                            }
                        )
                    }
                }
            }
        }
    }
}