package com.agisnet.data.analysis

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class InputValidatorTest {
    @Test
    fun trimsAndAcceptsNormalText() {
        assertEquals("hello", InputValidator.normalize("  hello  "))
        assertNull(InputValidator.validate("  hello  "))
    }

    @Test
    fun rejectsEmptyText() {
        assertEquals("Message is empty.", InputValidator.validate("   "))
    }

    @Test
    fun rejectsTooLongText() {
        val longText = "a".repeat(InputValidator.MAX_MESSAGE_CHARS + 1)
        assertEquals("Message is too long. Limit to ${InputValidator.MAX_MESSAGE_CHARS} characters.", InputValidator.validate(longText))
    }
}
