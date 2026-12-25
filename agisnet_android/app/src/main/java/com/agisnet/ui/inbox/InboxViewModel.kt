package com.agisnet.ui.inbox

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.agisnet.data.local.AnalyzedMessageEntity
import com.agisnet.data.local.AnalyzedMessageRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class InboxViewModel(
    private val messageRepository: AnalyzedMessageRepository,
) : ViewModel() {
    val records: StateFlow<List<AnalyzedMessageEntity>> = messageRepository.observeAll()
        .stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5_000),
            initialValue = emptyList(),
        )

    fun observeRecord(id: String): Flow<AnalyzedMessageEntity?> = messageRepository.observeById(id)

    fun deleteRecord(id: String) {
        viewModelScope.launch {
            withContext(Dispatchers.IO) { messageRepository.deleteById(id) }
        }
    }

    fun clearAll() {
        viewModelScope.launch {
            withContext(Dispatchers.IO) { messageRepository.clearAll() }
        }
    }
}

class InboxViewModelFactory(
    private val messageRepository: AnalyzedMessageRepository,
) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        return InboxViewModel(messageRepository) as T
    }
}
