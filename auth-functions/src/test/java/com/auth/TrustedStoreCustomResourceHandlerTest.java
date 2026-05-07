package com.auth;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.LambdaLogger;
import com.amazonaws.services.lambda.runtime.events.CloudFormationCustomResourceEvent;
import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

public class TrustedStoreCustomResourceHandlerTest {

    private S3Client mockS3Client;
    private Context mockContext;
    private TrustedStoreCustomResourceHandler handler;
    private TrustedStoreCustomResourceHandler handlerSpy;

    @Before
    public void setUp() {
        mockS3Client = mock(S3Client.class);
        mockContext = mock(Context.class);
        when(mockContext.getLogger()).thenReturn(mock(LambdaLogger.class));
        when(mockContext.getRemainingTimeInMillis()).thenReturn(30_000);

        handler = new TrustedStoreCustomResourceHandler(mockS3Client);
        handlerSpy = spy(handler);

        // Stub sendResponse to prevent real HTTP calls to CloudFormation
        doReturn(null).when(handlerSpy).sendResponse(any(), any(), anyString(), any());
    }

    // ----- Change 1: null-guard condition (|| fix) -----

    @Test
    public void nullRequestType_sendsFailed() throws InterruptedException {
        CloudFormationCustomResourceEvent event = eventWithRequestType(null, "bucket", "key", List.of("cert"));

        handlerSpy.handleRequest(event, mockContext);

        verify(handlerSpy).sendResponse(any(), any(), eq("FAILED"), any());
        verify(mockS3Client, never()).putObject(any(PutObjectRequest.class), any());
    }

    @Test
    public void emptyCerts_sendsFailed() throws InterruptedException {
        CloudFormationCustomResourceEvent event = eventWithRequestType("Create", "bucket", "key", Collections.emptyList());

        handlerSpy.handleRequest(event, mockContext);

        verify(handlerSpy).sendResponse(any(), any(), eq("FAILED"), any());
        verify(mockS3Client, never()).putObject(any(PutObjectRequest.class), any());
    }

    // ----- Positive paths -----

    @Test
    public void createRequest_putsObjectAndSendsSuccess() throws InterruptedException {
        PutObjectResponse putResponse = mock(PutObjectResponse.class);
        when(putResponse.versionId()).thenReturn("v1");
        when(mockS3Client.putObject(any(PutObjectRequest.class), any())).thenReturn(putResponse);

        CloudFormationCustomResourceEvent event = eventWithRequestType("Create", "my-bucket", "truststore.pem", List.of("-----BEGIN CERTIFICATE-----"));

        handlerSpy.handleRequest(event, mockContext);

        verify(mockS3Client).putObject(any(PutObjectRequest.class), any());
        verify(handlerSpy).sendResponse(any(), any(), eq("SUCCESS"), any());
    }

    @Test
    public void deleteRequest_sendsSuccessWithoutCallingS3() throws InterruptedException {
        CloudFormationCustomResourceEvent event = eventWithRequestType("Delete", "bucket", "key", List.of("cert"));

        handlerSpy.handleRequest(event, mockContext);

        verify(handlerSpy).sendResponse(any(), any(), eq("SUCCESS"), any());
        verify(mockS3Client, never()).putObject(any(PutObjectRequest.class), any());
    }

    // ----- Helper -----

    private CloudFormationCustomResourceEvent eventWithRequestType(
            String requestType, String bucket, String key, List<String> certs) {
        CloudFormationCustomResourceEvent event = mock(CloudFormationCustomResourceEvent.class);
        when(event.getRequestType()).thenReturn(requestType);
        when(event.getResponseUrl()).thenReturn("https://cloudformation-response-url.example.com");
        when(event.getResourceProperties()).thenReturn(Map.of(
                "TrustStoreBucket", bucket,
                "TrustStoreKey", key,
                "Certs", certs
        ));
        when(event.getStackId()).thenReturn("stack-id");
        when(event.getRequestId()).thenReturn("request-id");
        when(event.getLogicalResourceId()).thenReturn("logical-id");
        return event;
    }
}
