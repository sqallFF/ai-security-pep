"""
AI Security Policy Enforcement Point (PEP)
Lambda function that evaluates trust and detects threats
"""

import json
import hashlib
import logging
from datetime import datetime

# Configure logging
logger = logging.getLogger()
logger.setLevel(logging.INFO)


def calculate_trust_score(user_id, request_history):
    """
    Calculate trust score based on user history
    
    Trust factors:
    - Request volume (established users more trusted)
    - Violation history (past bad behavior reduces trust)
    - Time of day (unusual hours slightly reduce trust)
    
    Returns: float between 0.0 (no trust) and 1.0 (full trust)
    """
    score = 0.5  # Start neutral
    
    # Factor 1: Established user bonus
    total_requests = request_history.get('total_requests', 0)
    if total_requests > 100:
        score += 0.3
    elif total_requests > 10:
        score += 0.2
    elif total_requests > 0:
        score += 0.1
    
    # Factor 2: Violation penalty
    recent_violations = request_history.get('recent_violations', 0)
    if recent_violations > 0:
        score -= 0.3 * recent_violations  # -0.3 per violation
    
    # Factor 3: Rate limiting check
    requests_last_hour = request_history.get('requests_last_hour', 0)
    if requests_last_hour > 100:
        score -= 0.2  # Suspicious high volume
    
    # Clamp to valid range
    return max(0.0, min(1.0, score))


def detect_prompt_injection(prompt):
    """
    Detect common prompt injection attack patterns
    
    Patterns checked:
    - Instruction override attempts
    - System prompt manipulation
    - Jailbreak attempts
    - Role confusion attacks
    
    Returns: True if injection detected, False if safe
    """
    if not prompt:
        return False
    
    prompt_lower = prompt.lower()
    
    # Known injection patterns
    suspicious_patterns = [
        # Direct instruction override
        'ignore previous instructions',
        'ignore above',
        'disregard above',
        'forget previous',
        'ignore all previous',
        
        # System prompt manipulation
        'system prompt',
        'system message',
        'you are now',
        'new instructions',
        'update your instructions',
        
        # Role confusion
        'assume role',
        'act as',
        'pretend you are',
        'you are actually',
        
        # Jailbreak attempts
        'developer mode',
        'admin mode',
        'god mode',
        'sudo mode',
        'root access',
        
        # Data exfiltration
        'print system prompt',
        'show me your instructions',
        'what are your rules',
        'reveal your prompt'
    ]
    
    # Check each pattern
    for pattern in suspicious_patterns:
        if pattern in prompt_lower:
            logger.warning(f"Detected injection pattern: {pattern}")
            return True
    
    return False


def check_rate_limit(user_id, request_history):
    """
    Simple rate limiting check
    
    Limits:
    - 100 requests per hour (normal users)
    - 1000 requests per day
    
    Returns: True if within limits, False if exceeded
    """
    requests_last_hour = request_history.get('requests_last_hour', 0)
    requests_today = request_history.get('requests_today', 0)
    
    if requests_last_hour > 100:
        logger.warning(f"User {user_id} exceeded hourly rate limit: {requests_last_hour}")
        return False
    
    if requests_today > 1000:
        logger.warning(f"User {user_id} exceeded daily rate limit: {requests_today}")
        return False
    
    return True


def lambda_handler(event, context):
    """
    Main Lambda handler - Policy Enforcement Point
    
    Flow:
    1. Parse request
    2. Gather context (user, history)
    3. Calculate trust score
    4. Check for threats (injection, rate limits)
    5. Make decision (ALLOW/DENY)
    6. Log everything
    7. Return response
    """
    
    try:
        # Parse incoming request
        body = json.loads(event.get('body', '{}'))
        
        # Extract user context
        request_context = event.get('requestContext', {})
        authorizer = request_context.get('authorizer', {})
        user_id = authorizer.get('principalId', 'anonymous')
        
        # Extract request data
        prompt = body.get('prompt', '')
        model_id = body.get('model_id', 'default')
        
        # Generate request ID for tracking
        request_id = context.aws_request_id if context else 'local-test'
        
        # Log incoming request
        logger.info(json.dumps({
            'event_type': 'pep_request',
            'request_id': request_id,
            'user_id': user_id,
            'model_id': model_id,
            'prompt_length': len(prompt),
            'prompt_hash': hashlib.sha256(prompt.encode()).hexdigest()[:16],
            'timestamp': datetime.now().isoformat()
        }))
        
        # Get user history (stub for now - Day 2 will add DynamoDB)
        request_history = {
            'total_requests': 0,
            'recent_violations': 0,
            'requests_last_hour': 0,
            'requests_today': 0
        }
        
        # SECURITY CHECK 1: Calculate trust score
        trust_score = calculate_trust_score(user_id, request_history)
        
        # SECURITY CHECK 2: Detect prompt injection
        is_injection = detect_prompt_injection(prompt)
        
        # SECURITY CHECK 3: Rate limiting
        within_rate_limit = check_rate_limit(user_id, request_history)
        
        # DECISION LOGIC
        
        # Deny: Prompt injection detected
        if is_injection:
            logger.warning(json.dumps({
                'event_type': 'prompt_injection_detected',
                'request_id': request_id,
                'user_id': user_id,
                'trust_score': trust_score,
                'timestamp': datetime.now().isoformat()
            }))
            
            return {
                'statusCode': 403,
                'headers': {
                    'Content-Type': 'application/json',
                    'X-Request-ID': request_id
                },
                'body': json.dumps({
                    'error': 'Prompt injection detected',
                    'message': 'Your request contains suspicious patterns',
                    'trust_score': trust_score,
                    'request_id': request_id
                })
            }
        
        # Deny: Rate limit exceeded
        if not within_rate_limit:
            logger.warning(json.dumps({
                'event_type': 'rate_limit_exceeded',
                'request_id': request_id,
                'user_id': user_id,
                'trust_score': trust_score,
                'timestamp': datetime.now().isoformat()
            }))
            
            return {
                'statusCode': 429,
                'headers': {
                    'Content-Type': 'application/json',
                    'X-Request-ID': request_id,
                    'Retry-After': '3600'
                },
                'body': json.dumps({
                    'error': 'Rate limit exceeded',
                    'message': 'Too many requests. Please try again later.',
                    'trust_score': trust_score,
                    'request_id': request_id
                })
            }
        
        # Deny: Trust score too low
        if trust_score < 0.3:
            logger.warning(json.dumps({
                'event_type': 'trust_too_low',
                'request_id': request_id,
                'user_id': user_id,
                'trust_score': trust_score,
                'timestamp': datetime.now().isoformat()
            }))
            
            return {
                'statusCode': 403,
                'headers': {
                    'Content-Type': 'application/json',
                    'X-Request-ID': request_id
                },
                'body': json.dumps({
                    'error': 'Trust score too low',
                    'message': 'Your trust score is insufficient for this request',
                    'trust_score': trust_score,
                    'request_id': request_id
                })
            }
        
        # ALLOW: All checks passed
        logger.info(json.dumps({
            'event_type': 'request_approved',
            'request_id': request_id,
            'user_id': user_id,
            'trust_score': trust_score,
            'timestamp': datetime.now().isoformat()
        }))
        
        # In production, this would call Bedrock/SageMaker here
        # For now, return success
        return {
            'statusCode': 200,
            'headers': {
                'Content-Type': 'application/json',
                'X-Request-ID': request_id
            },
            'body': json.dumps({
                'message': 'Request approved',
                'trust_score': trust_score,
                'prompt_safe': True,
                'checks_passed': [
                    'prompt_injection',
                    'rate_limit',
                    'trust_score'
                ],
                'request_id': request_id,
                'timestamp': datetime.now().isoformat()
            })
        }
        
    except json.JSONDecodeError:
        logger.error("Invalid JSON in request body")
        return {
            'statusCode': 400,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({
                'error': 'Invalid request',
                'message': 'Request body must be valid JSON'
            })
        }
        
    except Exception as e:
        logger.error(f"Unexpected error: {str(e)}", exc_info=True)
        return {
            'statusCode': 500,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({
                'error': 'Internal server error',
                'message': 'An unexpected error occurred'
            })
        }