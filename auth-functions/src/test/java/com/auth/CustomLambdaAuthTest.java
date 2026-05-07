package com.auth;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.LambdaLogger;
import com.amazonaws.services.lambda.runtime.events.APIGatewayV2CustomAuthorizerEvent;
import org.junit.Before;
import org.junit.Test;

import java.util.Collections;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class CustomLambdaAuthTest {

    private CustomLambdaAuth handler;
    private Context context;

    @Before
    public void setUp() {
        handler = new CustomLambdaAuth();
        context = mock(Context.class);
        when(context.getLogger()).thenReturn(mock(LambdaLogger.class));
    }

    @Test
    public void matchingToken_returnsAuthorized() {
        APIGatewayV2CustomAuthorizerEvent event = mock(APIGatewayV2CustomAuthorizerEvent.class);
        when(event.getHeaders()).thenReturn(Map.of("authorization", "SECRET_TOKEN"));

        @SuppressWarnings("unchecked")
        Map<String, String> result = (Map<String, String>) handler.handleRequest(event, context);

        assertEquals("true", result.get("isAuthorized"));
    }

    @Test
    public void wrongToken_returnsUnauthorized() {
        APIGatewayV2CustomAuthorizerEvent event = mock(APIGatewayV2CustomAuthorizerEvent.class);
        when(event.getHeaders()).thenReturn(Map.of("authorization", "WRONG_TOKEN"));

        @SuppressWarnings("unchecked")
        Map<String, String> result = (Map<String, String>) handler.handleRequest(event, context);

        assertEquals("false", result.get("isAuthorized"));
    }

    @Test
    public void missingHeader_returnsUnauthorized() {
        APIGatewayV2CustomAuthorizerEvent event = mock(APIGatewayV2CustomAuthorizerEvent.class);
        when(event.getHeaders()).thenReturn(Collections.emptyMap());

        @SuppressWarnings("unchecked")
        Map<String, String> result = (Map<String, String>) handler.handleRequest(event, context);

        assertEquals("false", result.get("isAuthorized"));
    }
}
